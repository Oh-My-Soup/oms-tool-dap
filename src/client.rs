//! Async `Content-Length`-framed Debug Adapter Protocol wire client (`DapClient`)
//! with `seq`/`request_seq` correlation, live event buffering (`initialized`, `stopped`,
//! `output`, `terminated`, `breakpoint`), bounded output ring buffer, and process-group
//! subprocess cleanup on `disconnect` / `Drop`.

use std::{
    collections::{HashMap, VecDeque},
    ffi::OsStr,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use oms_confinement::{ConfinedChild, ConfinementPolicy, spawn_confined};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{Mutex, Notify, oneshot},
};

use crate::{
    error::DapError,
    framing::{
        DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, DapWireMessage, read_dap_frame,
        write_dap_frame,
    },
    policy::DapAdapterPrincipal,
    types::{
        BoundedOutputRing, DEFAULT_MAX_BUFFERED_EVENTS, DEFAULT_MAX_OUTPUT_BYTES, DapBufferedEvent,
        DapCapabilities, DapSessionStatus,
    },
};

/// Default per-request DAP command timeout (15 seconds).
pub const DEFAULT_DAP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Sanitized non-interactive environment allowlist passed to spawned debug adapters.
pub fn default_sanitized_dap_env(workspace_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
        (
            "HOME".to_owned(),
            workspace_dir.to_string_lossy().into_owned(),
        ),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
        ("TERM".to_owned(), "dumb".to_owned()),
    ]
}

/// Configuration for [`DapClient`].
#[derive(Debug, Clone)]
pub struct DapClientConfig {
    pub request_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_output_bytes: usize,
    pub max_buffered_events: usize,
    pub allowed_env: Vec<(String, String)>,
}

impl DapClientConfig {
    pub fn for_workspace(workspace_dir: &Path) -> Self {
        Self {
            request_timeout: DEFAULT_DAP_REQUEST_TIMEOUT,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_buffered_events: DEFAULT_MAX_BUFFERED_EVENTS,
            allowed_env: default_sanitized_dap_env(workspace_dir),
        }
    }
}

/// Live adapter-event-driven mutable state tracked by [`DapClient`].
#[derive(Debug)]
pub struct LiveDapRuntimeState {
    pub status: DapSessionStatus,
    pub initialized_seen: bool,
    pub thread_id: Option<u64>,
    pub stop_reason: Option<String>,
    pub stop_description: Option<String>,
    pub hit_breakpoint_ids: Vec<u64>,
    pub exit_code: Option<i64>,
    pub stop_epoch: u64,
    pub output_ring: BoundedOutputRing,
    pub events: VecDeque<DapBufferedEvent>,
    pub max_buffered_events: usize,
}

impl LiveDapRuntimeState {
    fn new(max_output_bytes: usize, max_buffered_events: usize) -> Self {
        Self {
            status: DapSessionStatus::Launching,
            initialized_seen: false,
            thread_id: None,
            stop_reason: None,
            stop_description: None,
            hit_breakpoint_ids: Vec::new(),
            exit_code: None,
            stop_epoch: 0,
            output_ring: BoundedOutputRing::new(max_output_bytes),
            events: VecDeque::with_capacity(max_buffered_events.min(64)),
            max_buffered_events: max_buffered_events.max(16),
        }
    }

    fn ingest_event(&mut self, seq: u64, event: String, body: Option<Value>) {
        match event.as_str() {
            "initialized" => {
                self.initialized_seen = true;
                if self.status == DapSessionStatus::Launching {
                    self.status = DapSessionStatus::Configuring;
                }
            }
            "stopped" => {
                self.status = DapSessionStatus::Stopped;
                self.stop_epoch = self.stop_epoch.saturating_add(1);
                if let Some(ref payload) = body {
                    self.stop_reason = payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    self.stop_description = payload
                        .get("description")
                        .and_then(Value::as_str)
                        .or_else(|| payload.get("text").and_then(Value::as_str))
                        .map(str::to_owned);
                    if let Some(tid) = payload.get("threadId").and_then(Value::as_u64) {
                        self.thread_id = Some(tid);
                    }
                    self.hit_breakpoint_ids = payload
                        .get("hitBreakpointIds")
                        .and_then(Value::as_array)
                        .map_or_default(|arr| arr.iter().filter_map(Value::as_u64).collect());
                }
            }
            "continued" => {
                self.status = DapSessionStatus::Running;
                self.stop_reason = None;
                self.stop_description = None;
                self.hit_breakpoint_ids.clear();
            }
            "output" => {
                if let Some(text) = body
                    .as_ref()
                    .and_then(|payload| payload.get("output"))
                    .and_then(Value::as_str)
                {
                    self.output_ring.push(text);
                }
            }
            "exited" => {
                if let Some(code) = body
                    .as_ref()
                    .and_then(|payload| payload.get("exitCode"))
                    .and_then(Value::as_i64)
                {
                    self.exit_code = Some(code);
                }
            }
            "terminated" => {
                self.status = DapSessionStatus::Terminated;
                self.stop_epoch = self.stop_epoch.saturating_add(1);
            }
            _ => {}
        }

        if self.events.len() >= self.max_buffered_events {
            self.events.pop_front();
        }
        self.events.push_back(DapBufferedEvent { seq, event, body });
    }
}

#[derive(Debug, Clone)]
enum LatchedDapFault {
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

impl LatchedDapFault {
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

enum SupervisedAdapterProcess {
    Confined(Arc<Mutex<Option<ConfinedChild>>>),
    CleanEnv {
        child: Box<Mutex<Option<tokio::process::Child>>>,
        pgid: Option<u32>,
    },
    #[cfg(test)]
    FailingKill,
}

type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

struct SharedDapState {
    pending: Mutex<HashMap<u64, oneshot::Sender<Result<Value, DapError>>>>,
    runtime: Mutex<LiveDapRuntimeState>,
    event_notify: Notify,
    latched_fault: Mutex<Option<LatchedDapFault>>,
    next_seq: AtomicU64,
}

/// Async `Content-Length` DAP wire multiplexer driving one debug adapter subprocess.
pub struct DapClient {
    adapter_name: String,
    principal: Option<Arc<DapAdapterPrincipal>>,
    config: DapClientConfig,
    writer: Arc<Mutex<Option<BoxAsyncWrite>>>,
    shared: Arc<SharedDapState>,
    capabilities: Mutex<DapCapabilities>,
    disposed: AtomicBool,
    pid: Option<u32>,
    process: SupervisedAdapterProcess,
    reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl DapClient {
    /// Spawn an OS-confined DAP adapter subprocess via [`oms_confinement::spawn_confined`].
    pub async fn spawn_confined<I, S>(
        adapter_name: impl Into<String>,
        principal: Arc<DapAdapterPrincipal>,
        mut policy: ConfinementPolicy,
        args: I,
        config: DapClientConfig,
    ) -> Result<Self, DapError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        principal.check_active()?;
        if policy.allowed_env.is_empty() {
            policy = policy.with_allowed_env(config.allowed_env.clone());
        }
        principal.validate_confinement_policy(&policy)?;

        let mut child = spawn_confined(&policy, args)?;
        let pid = child.id();
        let stdin = child.take_stdin().ok_or_else(|| {
            DapError::TransportClosed("confined DAP adapter missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            DapError::TransportClosed("confined DAP adapter missing piped stdout".to_owned())
        })?;

        let child_slot = Arc::new(Mutex::new(Some(child)));
        principal.attach_child(Arc::clone(&child_slot)).await?;

        Ok(Self::from_parts(
            adapter_name.into(),
            Some(principal),
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedAdapterProcess::Confined(child_slot),
        ))
    }

    /// Spawn a DAP adapter subprocess in a dedicated process group (`setpgid(0, 0)`)
    /// with a sanitized environment (`env_clear` + explicit allowlist) and `kill_on_drop(true)`.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public async signature; callers await it inside the runtime it spawns on"
    )]
    pub async fn spawn_clean_env<I, S>(
        adapter_name: impl Into<String>,
        cwd: &Path,
        program: impl AsRef<Path>,
        args: I,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
    ) -> Result<Self, DapError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        if let Some(ref active) = principal {
            active.check_active()?;
        }
        let program_path: PathBuf = program.as_ref().to_path_buf();
        let mut std_cmd = std::process::Command::new(&program_path);
        std_cmd
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear()
            .process_group(0);

        if cwd.is_dir() {
            std_cmd.current_dir(cwd);
        }
        for (key, value) in &config.allowed_env {
            std_cmd.env(key, value);
        }

        let mut cmd = tokio::process::Command::from(std_cmd);
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|error| {
            DapError::Io(format!(
                "failed spawning DAP adapter `{}`: {error}",
                program_path.display()
            ))
        })?;

        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| {
            DapError::TransportClosed("spawned DAP adapter missing piped stdin".to_owned())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            DapError::TransportClosed("spawned DAP adapter missing piped stdout".to_owned())
        })?;

        Ok(Self::from_parts(
            adapter_name.into(),
            principal,
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedAdapterProcess::CleanEnv {
                child: Box::new(Mutex::new(Some(child))),
                pgid: pid,
            },
        ))
    }

    fn from_parts<R>(
        adapter_name: String,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
        writer: BoxAsyncWrite,
        reader: R,
        pid: Option<u32>,
        process: SupervisedAdapterProcess,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let writer_arc = Arc::new(Mutex::new(Some(writer)));
        let shared = Arc::new(SharedDapState {
            pending: Mutex::new(HashMap::new()),
            runtime: Mutex::new(LiveDapRuntimeState::new(
                config.max_output_bytes,
                config.max_buffered_events,
            )),
            event_notify: Notify::new(),
            latched_fault: Mutex::new(None),
            next_seq: AtomicU64::new(1),
        });

        let reader_shared = Arc::clone(&shared);
        let reader_writer = Arc::clone(&writer_arc);
        let max_header = config.max_header_bytes;
        let max_frame = config.max_frame_bytes;

        let handle = tokio::spawn(async move {
            run_dap_reader_loop(reader, reader_writer, reader_shared, max_header, max_frame).await;
        });

        Self {
            adapter_name,
            principal,
            config,
            writer: writer_arc,
            shared,
            capabilities: Mutex::new(DapCapabilities::default()),
            disposed: AtomicBool::new(false),
            pid,
            process,
            reader_task: Mutex::new(Some(handle)),
        }
    }

    /// A client with no adapter behind it, whose kill either succeeds or always fails.
    #[cfg(test)]
    pub(crate) fn without_adapter(kill_fails: bool) -> Self {
        let client = Self::from_parts(
            "fake".to_owned(),
            None,
            DapClientConfig::for_workspace(Path::new("/")),
            Box::new(tokio::io::sink()),
            tokio::io::empty(),
            None,
            if kill_fails {
                SupervisedAdapterProcess::FailingKill
            } else {
                SupervisedAdapterProcess::Confined(Arc::new(Mutex::new(None)))
            },
        );
        // Nothing would answer the `disconnect` request, so skip its timeout.
        client.disposed.store(true, Ordering::SeqCst);
        client
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub async fn capabilities(&self) -> DapCapabilities {
        self.capabilities.lock().await.clone()
    }

    pub async fn set_capabilities(&self, caps: DapCapabilities) {
        *self.capabilities.lock().await = caps;
    }

    pub async fn with_runtime<F, T>(&self, read: F) -> T
    where
        F: FnOnce(&LiveDapRuntimeState) -> T,
    {
        let guard = self.shared.runtime.lock().await;
        read(&guard)
    }

    pub async fn set_status(&self, status: DapSessionStatus) {
        self.shared.runtime.lock().await.status = status;
    }

    pub async fn buffered_events(&self) -> Vec<DapBufferedEvent> {
        self.shared
            .runtime
            .lock()
            .await
            .events
            .iter()
            .cloned()
            .collect()
    }

    fn check_active(&self) -> Result<(), DapError> {
        if let Some(ref principal) = self.principal {
            principal.check_active()?;
        }
        if self.disposed.load(Ordering::SeqCst) {
            return Err(DapError::TransportClosed(
                "DAP client has already been disconnected".to_owned(),
            ));
        }
        Ok(())
    }

    async fn check_latched_fault(&self) -> Result<(), DapError> {
        if let Some(ref fault) = *self.shared.latched_fault.lock().await {
            return Err(fault.to_error());
        }
        Ok(())
    }

    /// Send a DAP `request` (`seq`, `type: "request"`, `command`, `arguments`) and await its
    /// correlated `response` (`request_seq == seq`).
    #[expect(
        clippy::cast_possible_truncation,
        reason = "request timeouts are far below u64::MAX milliseconds; only reported in the error"
    )]
    pub async fn send_request(
        &self,
        command: &str,
        arguments: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<Value, DapError> {
        self.check_active()?;
        self.check_latched_fault().await?;

        let seq = self.shared.next_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.shared.pending.lock().await.insert(seq, tx);

        if let Some(ref fault) = *self.shared.latched_fault.lock().await {
            self.shared.pending.lock().await.remove(&seq);
            return Err(fault.to_error());
        }

        let req = DapWireMessage::Request {
            seq,
            command: command.to_owned(),
            arguments,
        };
        let timeout = timeout_override.unwrap_or(self.config.request_timeout);
        let max_frame = self.config.max_frame_bytes;

        let write_res = {
            let mut guard = self.writer.lock().await;
            match *guard {
                Some(ref mut pipe) => {
                    tokio::time::timeout(timeout, write_dap_frame(pipe, &req, max_frame)).await
                }
                None => Ok(Err(DapError::TransportClosed(
                    "DAP stdin pipe is closed".to_owned(),
                ))),
            }
        };

        match write_res {
            Err(_) => {
                self.shared.pending.lock().await.remove(&seq);
                return Err(DapError::Timeout {
                    command: command.to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            Ok(Err(err)) => {
                self.shared.pending.lock().await.remove(&seq);
                return Err(err);
            }
            Ok(Ok(())) => {}
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => {
                self.check_latched_fault().await?;
                Err(DapError::TransportClosed(format!(
                    "DAP adapter closed while awaiting `{command}` response"
                )))
            }
            Err(_) => {
                self.shared.pending.lock().await.remove(&seq);
                Err(DapError::Timeout {
                    command: command.to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                })
            }
        }
    }

    /// Wait until the `initialized` event has been received from the adapter.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "wait timeouts are far below u64::MAX milliseconds; only reported in the error"
    )]
    #[expect(
        clippy::let_underscore_must_use,
        reason = "an elapsed wait is detected by the deadline check on the next pass"
    )]
    pub async fn wait_for_initialized(&self, timeout: Duration) -> Result<(), DapError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.shared.event_notify.notified();
            if self.shared.runtime.lock().await.initialized_seen {
                return Ok(());
            }
            self.check_latched_fault().await?;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(DapError::Timeout {
                    command: "event:initialized".to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// Wait until `stop_epoch > after_epoch` (i.e. a new `stopped` or `terminated` event arrives)
    /// OR the session is already `Terminated`, bounded by `timeout`.
    ///
    /// Returns `(status, timed_out)`.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "an elapsed wait is detected by the deadline check on the next pass"
    )]
    pub async fn wait_for_stop_or_terminate(
        &self,
        after_epoch: u64,
        timeout: Duration,
    ) -> Result<(DapSessionStatus, bool), DapError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.shared.event_notify.notified();
            {
                let rt = self.shared.runtime.lock().await;
                if rt.status == DapSessionStatus::Terminated {
                    return Ok((DapSessionStatus::Terminated, false));
                }
                if rt.stop_epoch > after_epoch && rt.status == DapSessionStatus::Stopped {
                    return Ok((DapSessionStatus::Stopped, false));
                }
            }
            if self.shared.latched_fault.lock().await.is_some() {
                let mut rt = self.shared.runtime.lock().await;
                rt.status = DapSessionStatus::Terminated;
                return Ok((DapSessionStatus::Terminated, false));
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let status = self.shared.runtime.lock().await.status;
                return Ok((status, true));
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// Send DAP `disconnect` (best effort), close pipes, and terminate & reap the adapter process tree.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the disconnect request and process kill are best-effort cleanup"
    )]
    pub async fn disconnect_and_kill(&self, terminate_debuggee: bool) -> Result<(), DapError> {
        if !self.disposed.swap(true, Ordering::SeqCst) {
            let seq = self.shared.next_seq.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.shared.pending.lock().await.insert(seq, tx);
            let req = DapWireMessage::Request {
                seq,
                command: "disconnect".to_owned(),
                arguments: Some(json!({
                    "restart": false,
                    "terminateDebuggee": terminate_debuggee,
                })),
            };
            let _ = tokio::time::timeout(Duration::from_millis(800), async {
                if let Some(ref mut pipe) = *self.writer.lock().await {
                    let _ = write_dap_frame(pipe, &req, self.config.max_frame_bytes).await;
                }
                let _ = rx.await;
            })
            .await;
            self.shared.pending.lock().await.remove(&seq);
        }

        self.shared.runtime.lock().await.status = DapSessionStatus::Terminated;
        let _ = self.writer.lock().await.take();

        match &self.process {
            SupervisedAdapterProcess::Confined(slot) => {
                if let Some(mut child) = slot.lock().await.take() {
                    child.kill_tree().await.map_err(|error| {
                        DapError::Io(format!("ConfinedChild::kill_tree failed: {error}"))
                    })?;
                }
            }
            SupervisedAdapterProcess::CleanEnv { child, pgid } => {
                if let Some(mut adapter) = child.lock().await.take() {
                    if let Some(group_id) = *pgid {
                        signal_process_group_kill(group_id);
                    }
                    let _ = adapter.kill().await;
                    let _ = adapter.wait().await;
                }
            }
            #[cfg(test)]
            SupervisedAdapterProcess::FailingKill => {
                return Err(DapError::Io("injected kill failure".to_owned()));
            }
        }

        if let Some(handle) = self.reader_task.lock().await.take() {
            handle.abort();
        }
        Ok(())
    }
}

impl Drop for DapClient {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "drop cannot report a failed best-effort kill"
    )]
    fn drop(&mut self) {
        match self.process {
            SupervisedAdapterProcess::Confined(ref slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    if let Some(ref mut child) = *guard {
                        let _ = child.start_kill_tree();
                    }
                }
            }
            SupervisedAdapterProcess::CleanEnv { ref child, pgid } => {
                if let Ok(mut guard) = child.try_lock() {
                    if let Some(ref mut adapter) = *guard {
                        if let Some(group_id) = pgid {
                            signal_process_group_kill(group_id);
                        }
                        let _ = adapter.start_kill();
                    }
                }
            }
            #[cfg(test)]
            SupervisedAdapterProcess::FailingKill => {}
        }
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

fn signal_process_group_kill(pgid: u32) {
    if pgid == 0 {
        return;
    }
    let target = format!("-{pgid}");
    for bin in ["/usr/bin/kill", "/bin/kill", "kill"] {
        if std::process::Command::new(bin)
            .args(["-s", "KILL", "--", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
        {
            return;
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "a waiter that stopped listening or a closed adapter pipe needs no reply"
)]
async fn run_dap_reader_loop<R>(
    reader: R,
    writer: Arc<Mutex<Option<BoxAsyncWrite>>>,
    shared: Arc<SharedDapState>,
    max_header_bytes: usize,
    max_frame_bytes: usize,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut buf_reader = BufReader::new(reader);
    let fault = loop {
        match read_dap_frame(&mut buf_reader, max_header_bytes, max_frame_bytes).await {
            Ok(Some(DapWireMessage::Response {
                request_seq,
                success,
                command,
                message,
                body,
                ..
            })) => {
                if let Some(tx) = shared.pending.lock().await.remove(&request_seq) {
                    let outcome = if success {
                        Ok(body.unwrap_or(Value::Null))
                    } else {
                        Err(DapError::AdapterCommandFailed {
                            command,
                            message: message
                                .unwrap_or_else(|| "adapter returned success=false".to_owned()),
                        })
                    };
                    let _ = tx.send(outcome);
                }
            }

            Ok(Some(DapWireMessage::Event { seq, event, body })) => {
                shared.runtime.lock().await.ingest_event(seq, event, body);
                shared.event_notify.notify_waiters();
            }

            // Deny reverse requests (such as `runInTerminal`) fail-closed so confined adapters never escape!
            Ok(Some(DapWireMessage::Request {
                seq: req_seq,
                command,
                ..
            })) => {
                let resp_seq = shared.next_seq.fetch_add(1, Ordering::Relaxed);
                let deny_resp = DapWireMessage::Response {
                    seq: resp_seq,
                    request_seq: req_seq,
                    success: false,
                    command,
                    message: Some(
                        "reverse requests (e.g. runInTerminal) are denied by OMS DAP confinement"
                            .to_owned(),
                    ),
                    body: None,
                };
                if let Some(ref mut pipe) = *writer.lock().await {
                    let _ = write_dap_frame(pipe, &deny_resp, max_frame_bytes).await;
                }
            }

            Ok(None) => {
                break LatchedDapFault::Closed("DAP adapter closed stdout (EOF)".to_owned());
            }

            Err(err) => {
                break LatchedDapFault::from_error(&err);
            }
        }
    };

    *shared.latched_fault.lock().await = Some(fault.clone());
    let drained: Vec<_> = shared
        .pending
        .lock()
        .await
        .drain()
        .map(|(_, tx)| tx)
        .collect();
    for tx in drained {
        let _ = tx.send(Err(fault.to_error()));
    }
    shared.event_notify.notify_waiters();
}
