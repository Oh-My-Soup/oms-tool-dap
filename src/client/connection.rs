//! The connection to an adapter: frames in both directions, and who waits for which answer.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{Notify, mpsc, oneshot},
};

use super::runtime_state::LiveDapRuntimeState;
use crate::{
    error::DapError,
    framing::{DapWireMessage, encode_dap_frame, read_dap_frame, write_encoded_frame},
    types::DapSessionStatus,
};

/// Answers to requests of the adapter that may wait to be sent. While there are more, nothing is
/// read from the adapter.
const MAX_QUEUED_REPLIES: usize = 64;

/// How long the adapter may take to read an answer when [`MAX_QUEUED_REPLIES`] are waiting. After
/// that it counts as one that does not read its input. Many requests at once are no fault.
const FULL_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

type Answer = Result<Value, DapError>;

/// Why the connection ended.
#[derive(Debug, Clone)]
pub(super) enum ConnectionFault {
    FrameTooLarge {
        content_length: u64,
        max_frame_bytes: usize,
    },
    HeaderTooLarge {
        max_header_bytes: usize,
    },
    Framing(String),
    Closed(String),
}

impl ConnectionFault {
    fn to_error(&self) -> DapError {
        match self {
            Self::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => DapError::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            Self::HeaderTooLarge { max_header_bytes } => DapError::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            Self::Framing(msg) => DapError::Framing(msg.clone()),
            Self::Closed(msg) => DapError::TransportClosed(msg.clone()),
        }
    }

    fn from_error(err: &DapError) -> Self {
        match err {
            DapError::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => Self::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            DapError::HeaderTooLarge { max_header_bytes } => Self::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            DapError::Framing(msg) => Self::Framing(msg.clone()),
            other => Self::Closed(other.to_string()),
        }
    }
}

/// The input of the adapter.
struct FrameWriter {
    /// Taken for the time of a write. If the write is dropped or fails, half a frame may be in the
    /// pipe, and the pipe is closed instead of put back.
    pipe: tokio::sync::Mutex<Option<BoxAsyncWrite>>,
    max_frame_bytes: usize,
}

impl FrameWriter {
    async fn send(&self, message: &DapWireMessage) -> Result<(), DapError> {
        let frame = encode_dap_frame(message, self.max_frame_bytes)?;
        let mut slot = self.pipe.lock().await;
        let mut pipe = slot
            .take()
            .ok_or_else(|| DapError::TransportClosed("DAP stdin pipe is closed".to_owned()))?;
        write_encoded_frame(&mut pipe, &frame).await?;
        *slot = Some(pipe);
        Ok(())
    }
}

pub(super) struct Connection {
    writer: FrameWriter,
    /// The requests without an answer, by their `seq`.
    pending: Mutex<HashMap<u64, oneshot::Sender<Answer>>>,
    pub(super) runtime: tokio::sync::Mutex<LiveDapRuntimeState>,
    /// Notified after every event and at the end of the connection.
    pub(super) changed: Notify,
    /// Set once, when the connection ends.
    fault: OnceLock<ConnectionFault>,
    next_seq: AtomicU64,
}

impl Connection {
    pub(super) fn new(
        writer: BoxAsyncWrite,
        max_frame_bytes: usize,
        runtime: LiveDapRuntimeState,
    ) -> Self {
        Self {
            writer: FrameWriter {
                pipe: tokio::sync::Mutex::new(Some(writer)),
                max_frame_bytes,
            },
            pending: Mutex::new(HashMap::new()),
            runtime: tokio::sync::Mutex::new(runtime),
            changed: Notify::new(),
            fault: OnceLock::new(),
            next_seq: AtomicU64::new(1),
        }
    }

    fn lock_pending(&self) -> MutexGuard<'_, HashMap<u64, oneshot::Sender<Answer>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// # Errors
    ///
    /// The reason if the connection has ended.
    pub(super) fn check_open(&self) -> Result<(), DapError> {
        self.fault
            .get()
            .map_or(Ok(()), |fault| Err(fault.to_error()))
    }

    /// Send a request. `timeout` counts for sending it, and again for its answer.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "request timeouts are far below u64::MAX milliseconds; only reported in the error"
    )]
    pub(super) async fn begin_request(
        self: &Arc<Self>,
        command: &str,
        arguments: Option<Value>,
        timeout: Duration,
    ) -> Result<PendingAnswer, DapError> {
        let seq = self.next_seq();
        let (sender, answer) = oneshot::channel();
        self.lock_pending().insert(seq, sender);
        let pending = PendingAnswer {
            connection: Arc::clone(self),
            seq,
            command: command.to_owned(),
            timeout,
            answer,
        };
        // Only now, because `end` answers the requests that it finds after it set the fault.
        self.check_open()?;

        let request = DapWireMessage::Request {
            seq,
            command: command.to_owned(),
            arguments,
        };
        match tokio::time::timeout(timeout, self.writer.send(&request)).await {
            Ok(Ok(())) => Ok(pending),
            // Part of the request may have arrived.
            Ok(Err(DapError::Io(reason))) => Err(DapError::ConnectionLost(reason)),
            Ok(Err(error)) => Err(error),
            Err(_elapsed) => Err(DapError::Timeout {
                command: command.to_owned(),
                timeout_ms: timeout.as_millis() as u64,
            }),
        }
    }

    /// Exchange messages with the adapter until it closes its output or breaks the protocol.
    pub(super) async fn run<R>(self: Arc<Self>, reader: R, max_header_bytes: usize)
    where
        R: AsyncRead + Unpin,
    {
        let (replies, mut queued_replies) = mpsc::channel(MAX_QUEUED_REPLIES);
        let receive = async {
            let fault = self.read_messages(reader, max_header_bytes, replies).await;
            self.end(fault).await;
        };
        // The adapter may write a lot before it reads its input again. If the reader wrote the
        // replies itself, both sides could wait for each other.
        let reply = async {
            while let Some(message) = queued_replies.recv().await {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a broken connection also ends the reader, which reports it"
                )]
                let _ = self.writer.send(&message).await;
            }
        };
        tokio::join!(receive, reply);
    }

    async fn read_messages<R>(
        &self,
        reader: R,
        max_header_bytes: usize,
        replies: mpsc::Sender<DapWireMessage>,
    ) -> ConnectionFault
    where
        R: AsyncRead + Unpin,
    {
        let mut reader = BufReader::new(reader);
        loop {
            let message =
                read_dap_frame(&mut reader, max_header_bytes, self.writer.max_frame_bytes).await;
            match message {
                Ok(Some(DapWireMessage::Response {
                    request_seq,
                    success,
                    command,
                    message,
                    body,
                    ..
                })) => {
                    let waiting = self.lock_pending().remove(&request_seq);
                    let Some(sender) = waiting else {
                        continue;
                    };
                    let answer = if success {
                        Ok(body.unwrap_or(Value::Null))
                    } else {
                        Err(DapError::AdapterCommandFailed {
                            command,
                            message: message
                                .unwrap_or_else(|| "adapter returned success=false".to_owned()),
                        })
                    };
                    answer_request(sender, answer);
                }

                Ok(Some(DapWireMessage::Event { seq, event, body })) => {
                    self.runtime.lock().await.ingest_event(seq, event, body);
                    self.changed.notify_waiters();
                }

                // Deny reverse requests (such as `runInTerminal`) fail-closed so confined adapters never escape!
                Ok(Some(DapWireMessage::Request { seq, command, .. })) => {
                    let denial = DapWireMessage::Response {
                        seq: self.next_seq(),
                        request_seq: seq,
                        success: false,
                        command,
                        message: Some(
                            "reverse requests (e.g. runInTerminal) are denied by OMS DAP confinement"
                                .to_owned(),
                        ),
                        body: None,
                    };
                    let queued = replies.send_timeout(denial, FULL_QUEUE_TIMEOUT).await;
                    if queued.is_err() {
                        return ConnectionFault::Framing(format!(
                            "the adapter sent more than {MAX_QUEUED_REPLIES} requests without reading the answers"
                        ));
                    }
                }

                Ok(None) => {
                    return ConnectionFault::Closed("DAP adapter closed stdout (EOF)".to_owned());
                }
                Err(error) => return ConnectionFault::from_error(&error),
            }
        }
    }

    /// Mark the connection as ended and wake up everybody who waits for the adapter. Only the first
    /// fault counts.
    pub(super) async fn end(&self, fault: ConnectionFault) {
        let fault = self.fault.get_or_init(|| fault);
        let unanswered = std::mem::take(&mut *self.lock_pending());
        for sender in unanswered.into_values() {
            answer_request(sender, Err(fault.to_error()));
        }
        self.runtime.lock().await.status = DapSessionStatus::Terminated;
        self.changed.notify_waiters();
    }

    /// Close the input of the adapter.
    pub(super) async fn close_writer(&self) {
        drop(self.writer.pipe.lock().await.take());
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "the request may have been given up, and then nobody needs its answer"
)]
fn answer_request(sender: oneshot::Sender<Answer>, answer: Answer) {
    let _ = sender.send(answer);
}

/// A request that was sent. Dropping this gives the answer up.
pub(crate) struct PendingAnswer {
    connection: Arc<Connection>,
    seq: u64,
    command: String,
    timeout: Duration,
    answer: oneshot::Receiver<Answer>,
}

impl PendingAnswer {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "request timeouts are far below u64::MAX milliseconds; only reported in the error"
    )]
    pub(crate) async fn wait(mut self) -> Answer {
        match tokio::time::timeout(self.timeout, &mut self.answer).await {
            // Only the adapter itself can say that the command failed.
            Ok(Ok(Err(error))) if !matches!(error, DapError::AdapterCommandFailed { .. }) => {
                Err(DapError::ConnectionLost(error.to_string()))
            }
            Ok(Ok(answer)) => answer,
            Ok(Err(_closed)) => Err(DapError::ConnectionLost(format!(
                "DAP adapter closed while awaiting `{}` response",
                self.command
            ))),
            Err(_elapsed) => Err(DapError::Timeout {
                command: self.command.clone(),
                timeout_ms: self.timeout.as_millis() as u64,
            }),
        }
    }
}

impl Drop for PendingAnswer {
    fn drop(&mut self) {
        self.connection.lock_pending().remove(&self.seq);
    }
}
