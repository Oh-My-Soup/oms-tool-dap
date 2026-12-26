//! The connection to an adapter: frames in both directions, and who waits for which answer.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{
        Notify, Semaphore,
        mpsc::{self, error::SendTimeoutError},
        oneshot,
    },
    task::AbortHandle,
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

/// Requests of calls that may wait to be written. Further calls wait until there is room.
const MAX_QUEUED_REQUESTS: usize = 64;

/// Maximum concurrent in-flight `startDebugging` reverse requests permitted on one connection.
const MAX_INFLIGHT_START_DEBUGGING: usize = 16;

/// How long the adapter may take to read an answer when [`MAX_QUEUED_REPLIES`] are waiting. After
/// that it counts as one that does not read its input. Many requests at once are no fault.
const FULL_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

pub(crate) type ReverseRequestFuture =
    Pin<Box<dyn Future<Output = Result<Value, DapError>> + Send>>;

pub(crate) type StartDebuggingHandler =
    Arc<dyn Fn(Option<Value>) -> ReverseRequestFuture + Send + Sync>;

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
            DapError::TransportClosed(msg) => Self::Closed(msg.clone()),
            other => Self::Closed(other.to_string()),
        }
    }
}

/// A request for the adapter. Once started, it is written to its end even if the call that sent it is
/// cancelled, because the adapter would take the next request for the rest of it.
pub(super) struct Outgoing {
    frame: Vec<u8>,
    /// How long the adapter may take to read it.
    timeout: Duration,
    /// Told when all of it was written. Dropped if the pipe is closed before that. The other end is
    /// gone if the call was cancelled or has timed out.
    written: oneshot::Sender<()>,
}

/// Write requests and replies one after the other. This ends, and closes the pipe, if one of them
/// cannot be written completely. `reply_timeout` is how long the adapter may take to read a reply.
async fn write_messages(
    mut pipe: BoxAsyncWrite,
    mut requests: mpsc::Receiver<Outgoing>,
    mut replies: mpsc::Receiver<Vec<u8>>,
    reply_timeout: Duration,
) -> Result<(), DapError> {
    loop {
        tokio::select! {
            Some(frame) = replies.recv() => write_in_time(&mut pipe, &frame, reply_timeout).await?,
            Some(request) = requests.recv() => {
                // Nobody waits for it any more, so the program must not go on because of it.
                if request.written.is_closed() {
                    continue;
                }
                write_in_time(&mut pipe, &request.frame, request.timeout).await?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the call may have been cancelled, and then nobody waits for this"
                )]
                let _ = request.written.send(());
            }
            else => return Ok(()),
        }
    }
}

/// The only way to write to the adapter, so that no write can wait without an end.
async fn write_in_time(
    pipe: &mut BoxAsyncWrite,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), DapError> {
    tokio::time::timeout(timeout, write_encoded_frame(pipe, frame))
        .await
        .unwrap_or_else(|_elapsed| {
            Err(DapError::TransportClosed(format!(
                "the adapter did not read its input for {} ms",
                timeout.as_millis()
            )))
        })
}

pub(super) struct Connection {
    /// Read by [`write_messages`]. Closed together with the pipe.
    requests: mpsc::Sender<Outgoing>,
    max_frame_bytes: usize,
    /// The requests without an answer, by their `seq`.
    pending: Mutex<HashMap<u64, oneshot::Sender<Answer>>>,
    pub(super) runtime: tokio::sync::Mutex<LiveDapRuntimeState>,
    /// Notified after every event and at the end of the connection.
    pub(super) changed: Notify,
    /// Set once, when the connection ends.
    fault: OnceLock<ConnectionFault>,
    next_seq: AtomicU64,
    /// Optional reverse-request handler exclusively for DAP `startDebugging`.
    start_debugging_handler: Mutex<Option<StartDebuggingHandler>>,
    /// Bounds concurrent `startDebugging` reverse-request tasks on this connection.
    start_debugging_permits: Arc<Semaphore>,
    /// Active `startDebugging` tasks aborted when the connection ends.
    reverse_tasks: Mutex<Vec<AbortHandle>>,
}

impl Connection {
    /// The connection, and the requests that [`Self::run`] has to write.
    pub(super) fn new(
        max_frame_bytes: usize,
        runtime: LiveDapRuntimeState,
    ) -> (Self, mpsc::Receiver<Outgoing>) {
        let (requests, queued_requests) = mpsc::channel(MAX_QUEUED_REQUESTS);
        let connection = Self {
            requests,
            max_frame_bytes,
            pending: Mutex::new(HashMap::new()),
            runtime: tokio::sync::Mutex::new(runtime),
            changed: Notify::new(),
            fault: OnceLock::new(),
            next_seq: AtomicU64::new(1),
            start_debugging_handler: Mutex::new(None),
            start_debugging_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_START_DEBUGGING)),
            reverse_tasks: Mutex::new(Vec::new()),
        };
        (connection, queued_requests)
    }

    pub(super) fn set_start_debugging_handler(&self, handler: StartDebuggingHandler) {
        *self
            .start_debugging_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(handler);
    }

    pub(super) fn has_start_debugging_handler(&self) -> bool {
        self.start_debugging_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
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

    /// Why the connection ends, for a call that finds the pipe closed. That can be a moment before
    /// [`Self::end`]. On Windows, the adapter can also answer a request before its write is over.
    async fn end_reason(&self) -> DapError {
        loop {
            let changed = self.changed.notified();
            if let Err(reason) = self.check_open() {
                return reason;
            }
            changed.await;
        }
    }

    /// Send a request and wait until it is written.
    async fn send(&self, request: &DapWireMessage, timeout: Duration) -> Result<(), DapError> {
        let (sender, written) = oneshot::channel();
        let outgoing = Outgoing {
            frame: encode_dap_frame(request, self.max_frame_bytes)?,
            timeout,
            written: sender,
        };
        if self.requests.send(outgoing).await.is_err() {
            return Err(self.end_reason().await);
        }
        if written.await.is_err() {
            // Part of the request may have arrived.
            let reason = self.end_reason().await;
            return Err(DapError::ConnectionLost(reason.to_string()));
        }
        Ok(())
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
        match tokio::time::timeout(timeout, self.send(&request, timeout)).await {
            Ok(sent) => sent.map(|()| pending),
            Err(_elapsed) => Err(DapError::Timeout {
                command: command.to_owned(),
                timeout_ms: timeout.as_millis() as u64,
            }),
        }
    }

    /// Exchange messages with the adapter until it closes its output, breaks the protocol, or does not
    /// read its input in time. Returns which of them it was, for [`Self::end`].
    pub(super) async fn run<R>(
        self: &Arc<Self>,
        reader: R,
        max_header_bytes: usize,
        writer: BoxAsyncWrite,
        requests: mpsc::Receiver<Outgoing>,
        reply_timeout: Duration,
    ) -> ConnectionFault
    where
        R: AsyncRead + Unpin,
    {
        let (replies, queued_replies) = mpsc::channel(MAX_QUEUED_REPLIES);
        // The adapter may write a lot before it reads its input again. If the reader wrote the
        // replies itself, both sides could wait for each other.
        let write = async {
            let written = write_messages(writer, requests, queued_replies, reply_timeout).await;
            if let Err(DapError::Io(_)) = &written {
                // The adapter has probably ended. Its last output can still be read, and the reader
                // reports the end, unless only the input was closed.
                tokio::time::sleep(reply_timeout).await;
            }
            written.map_or_else(
                |error| ConnectionFault::from_error(&error),
                |()| ConnectionFault::Closed("the client was dropped".to_owned()),
            )
        };
        // The end of one side ends the other, which also closes the input of the adapter.
        tokio::select! {
            fault = self.read_messages(reader, max_header_bytes, replies) => fault,
            fault = write => fault,
        }
    }

    async fn read_messages<R>(
        self: &Arc<Self>,
        reader: R,
        max_header_bytes: usize,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> ConnectionFault
    where
        R: AsyncRead + Unpin,
    {
        let mut reader = BufReader::new(reader);
        loop {
            let message = read_dap_frame(&mut reader, max_header_bytes, self.max_frame_bytes).await;
            match message {
                Ok(Some(DapWireMessage::Response {
                    request_seq,
                    success,
                    command,
                    message,
                    body,
                    ..
                })) => {
                    if success {
                        // Also if the call was cancelled, because the program runs all the same.
                        let mut runtime = self.runtime.lock().await;
                        runtime.ingest_success(&command, request_seq);
                    }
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
                    let next_request = self.next_seq.load(Ordering::Relaxed);
                    let mut runtime = self.runtime.lock().await;
                    runtime.ingest_event(seq, event, body, next_request);
                    drop(runtime);
                    self.changed.notify_waiters();
                }

                // Route `startDebugging` to the bounded child-session handler when installed;
                // deny all other reverse requests (such as `runInTerminal`) fail-closed so
                // confined adapters never escape!
                Ok(Some(DapWireMessage::Request {
                    seq,
                    command,
                    arguments,
                })) => {
                    if command == "startDebugging" {
                        let handler = self
                            .start_debugging_handler
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        if let Some(handler) = handler {
                            if let Ok(permit) =
                                Arc::clone(&self.start_debugging_permits).try_acquire_owned()
                            {
                                let conn = Arc::clone(self);
                                let reply_tx = replies.clone();
                                let handle = tokio::spawn(async move {
                                    let _permit = permit;
                                    let outcome = (handler)(arguments).await;
                                    let response = match outcome {
                                        Ok(body) => DapWireMessage::Response {
                                            seq: conn.next_seq(),
                                            request_seq: seq,
                                            success: true,
                                            command: "startDebugging".to_owned(),
                                            message: None,
                                            body: Some(body),
                                        },
                                        Err(error) => DapWireMessage::Response {
                                            seq: conn.next_seq(),
                                            request_seq: seq,
                                            success: false,
                                            command: "startDebugging".to_owned(),
                                            message: Some(error.to_string()),
                                            body: None,
                                        },
                                    };
                                    if let Ok(frame) =
                                        encode_dap_frame(&response, conn.max_frame_bytes)
                                    {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "connection may have already ended while child session started"
                                        )]
                                        let _ =
                                            reply_tx.send_timeout(frame, FULL_QUEUE_TIMEOUT).await;
                                    }
                                })
                                .abort_handle();
                                let mut tasks = self
                                    .reverse_tasks
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if self.fault.get().is_some() {
                                    handle.abort();
                                } else {
                                    tasks.retain(|existing| !existing.is_finished());
                                    tasks.push(handle);
                                }
                                continue;
                            }

                            let denial = DapWireMessage::Response {
                                seq: self.next_seq(),
                                request_seq: seq,
                                success: false,
                                command,
                                message: Some(format!(
                                    "too many concurrent startDebugging reverse requests (limit {MAX_INFLIGHT_START_DEBUGGING})"
                                )),
                                body: None,
                            };
                            let frame = match encode_dap_frame(&denial, self.max_frame_bytes) {
                                Ok(frame) => frame,
                                Err(error) => {
                                    return ConnectionFault::from_error(&error);
                                }
                            };
                            let queued = replies.send_timeout(frame, FULL_QUEUE_TIMEOUT).await;
                            if let Err(SendTimeoutError::Timeout(_)) = queued {
                                return ConnectionFault::Framing(format!(
                                    "the adapter sent more than {MAX_QUEUED_REPLIES} requests without reading the answers"
                                ));
                            }
                            continue;
                        }
                    }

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
                    let frame = match encode_dap_frame(&denial, self.max_frame_bytes) {
                        Ok(frame) => frame,
                        Err(error) => return ConnectionFault::from_error(&error),
                    };
                    let queued = replies.send_timeout(frame, FULL_QUEUE_TIMEOUT).await;
                    if let Err(SendTimeoutError::Timeout(_)) = queued {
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

    /// Abort all in-flight reverse-request tasks (`startDebugging`).
    pub(super) fn abort_reverse_tasks(&self) {
        let active_reverse = std::mem::take(
            &mut *self
                .reverse_tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for task in active_reverse {
            task.abort();
        }
    }

    /// Synchronously mark the connection closed and abort every in-flight reverse-request task
    /// when [`super::DapClient`] is dropped without calling `disconnect_and_kill()`.
    pub(super) fn abort_on_drop(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fault may already have been set if the connection ended before Drop"
        )]
        let _ = self.fault.set(ConnectionFault::Closed(
            "the debug client was dropped".to_owned(),
        ));
        *self
            .start_debugging_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.abort_reverse_tasks();
        self.changed.notify_waiters();
    }

    /// Mark the connection as ended and wake up everybody who waits for the adapter. Only the first
    /// fault counts.
    pub(super) async fn end(&self, fault: ConnectionFault) {
        let fault = self.fault.get_or_init(|| fault);
        *self
            .start_debugging_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.abort_reverse_tasks();
        let unanswered = std::mem::take(&mut *self.lock_pending());
        for sender in unanswered.into_values() {
            answer_request(sender, Err(fault.to_error()));
        }
        self.runtime.lock().await.status = DapSessionStatus::Terminated;
        self.changed.notify_waiters();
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

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;
    use crate::framing::DEFAULT_MAX_FRAME_BYTES;

    /// Longer than any step here takes.
    const DEADLINE: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn a_closed_pipe_is_reported_with_the_reason_of_the_end() {
        let runtime = LiveDapRuntimeState::new(64, 16);
        let (connection, requests) = Connection::new(1024, runtime);
        let connection = Arc::new(connection);
        // The adapter answers with a frame that is too large before the request is written.
        let (writer, _input) = tokio::io::duplex(16);
        let answer = b"Content-Length: 67108864\r\n\r\n".as_slice();
        let mut early = std::pin::pin!(connection.begin_request("early", None, DEADLINE));
        assert_waits(&mut early).await;
        let fault = connection
            .run(answer, 1024, Box::new(writer), requests, DEADLINE)
            .await;

        // The adapter is killed now, and the calls have to wait for the end.
        let mut late = std::pin::pin!(connection.begin_request("late", None, DEADLINE));
        assert_waits(&mut early).await;
        assert_waits(&mut late).await;
        connection.end(fault).await;
        let early = early.await.map(drop);
        assert!(
            matches!(&early, Err(DapError::ConnectionLost(reason)) if reason.contains("67108864")),
            "{early:?}"
        );
        let late = late.await.map(drop);
        assert!(
            matches!(&late, Err(DapError::FrameTooLarge { .. })),
            "{late:?}"
        );
    }

    async fn assert_waits(call: &mut (impl Future + Unpin)) {
        tokio::select! {
            biased;
            _ = call => panic!("the call must wait"),
            () = std::future::ready(()) => {}
        }
    }

    #[tokio::test]
    async fn a_request_that_somebody_waits_for_is_not_skipped() {
        let runtime = LiveDapRuntimeState::new(64, 16);
        let (connection, requests) = Connection::new(DEFAULT_MAX_FRAME_BYTES, runtime);
        let (_replies, queued_replies) = mpsc::channel(1);
        let pipe = Box::new(tokio::io::sink());
        let request = DapWireMessage::Request {
            seq: 1,
            command: "threads".to_owned(),
            arguments: None,
        };
        // Its time is over when the writer comes to it, but the call does not know that yet.
        let timeout = Duration::ZERO;
        tokio::select! {
            sent = connection.send(&request, timeout) => sent.expect("the pipe is open"),
            ended = write_messages(pipe, requests, queued_replies, timeout) => {
                panic!("the writer ended: {ended:?}")
            }
        }
    }
}
