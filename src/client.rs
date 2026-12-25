//! Async `Content-Length`-framed Debug Adapter Protocol wire client (`DapClient`)
//! with `seq`/`request_seq` correlation, live event buffering (`initialized`, `stopped`,
//! `output`, `terminated`, `breakpoint`), bounded output ring buffer, stdio / localhost-TCP /
//! Unix-socket transports, and process tree subprocess cleanup on `disconnect` / `Drop`.

mod connection;
#[cfg(test)]
pub(crate) mod fake_adapter;
mod runtime_state;
mod socket_client;
#[cfg(test)]
mod tests;
mod transport;

#[cfg(unix)]
use std::path::PathBuf;
use std::{
    ffi::OsStr,
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use oms_confinement::{
    CHILD_LOCALE, ChildSlot, ConfinementPolicy, StdioConfig, StdioMode, TreeSlot,
    default_search_path, spawn_clean_env, spawn_confined_with_stdio,
};
use serde_json::{Value, json};
#[cfg(test)]
use tokio::io::AsyncWrite;
use tokio::{io::AsyncRead, sync::Mutex, task::AbortHandle};

use self::connection::{BoxAsyncWrite, Connection, ConnectionFault, PendingAnswer};
pub(crate) use self::connection::{ReverseRequestFuture, StartDebuggingHandler};
#[cfg(unix)]
use self::transport::OwnedUnixSocket;
#[cfg(unix)]
pub use self::transport::validate_unix_socket_path;
#[cfg(unix)]
pub(crate) use self::transport::verify_private_socket_parent_dir;
pub use self::{
    runtime_state::LiveDapRuntimeState,
    transport::{DEFAULT_SOCKET_READY_TIMEOUT, validate_dap_tcp_target},
};
use crate::{
    error::DapError,
    framing::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES},
    policy::DapAdapterPrincipal,
    types::{
        DEFAULT_MAX_BUFFERED_EVENTS, DEFAULT_MAX_OUTPUT_BYTES, DapBufferedEvent, DapCapabilities,
        DapSessionStatus,
    },
};

/// Default per-request DAP command timeout (15 seconds).
pub const DEFAULT_DAP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// How long an adapter may take to end the debugged program before it is killed.
const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(800);

/// Sanitized non-interactive environment allowlist passed to spawned debug adapters.
pub fn default_sanitized_dap_env(workspace_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), default_search_path()),
        (
            "HOME".to_owned(),
            workspace_dir.to_string_lossy().into_owned(),
        ),
        ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
        ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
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

/// Nobody reads the error stream of the adapter. A pipe would fill up and block it.
const ADAPTER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

/// For TCP adapters, DAP frames flow over the TCP socket; stdout is piped only to read optional
/// listening banners and avoid blocking the child.
const TCP_ADAPTER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Null,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

/// For Unix-socket adapters, DAP frames flow over the socket so standard streams are discarded.
#[cfg(unix)]
const SOCKET_ADAPTER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Null,
    stdout: StdioMode::Null,
    stderr: StdioMode::Null,
};

/// Reconnect endpoint exposed by socket/TCP parent clients for `startDebugging` child sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChildConnectEndpoint {
    Tcp {
        host: String,
        port: u16,
        allow_non_loopback: bool,
    },
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// The adapter process. The principal shares the slot to kill it on revocation. Dropping a child
/// kills its process tree.
#[derive(Clone)]
pub(super) enum SupervisedAdapterProcess {
    Confined(ChildSlot),
    CleanEnv(TreeSlot),
    ConnectedOnly {
        unconfined: bool,
    },
    #[cfg(test)]
    FailingKill,
}

impl SupervisedAdapterProcess {
    /// Non-blocking check whether the supervised adapter subprocess has already exited.
    pub(super) async fn try_wait_exited(&self) -> Option<String> {
        match self {
            Self::Confined(slot) => {
                let mut guard = slot.lock().await;
                guard
                    .as_mut()
                    .and_then(|child| child.try_wait().ok().flatten())
                    .map(|status| format!("exited with {status}"))
            }
            Self::CleanEnv(slot) => {
                let mut guard = slot.lock().await;
                guard
                    .as_mut()
                    .and_then(|tree| tree.try_wait().ok().flatten())
                    .map(|status| format!("exited with {status}"))
            }
            Self::ConnectedOnly { .. } => None,
            #[cfg(test)]
            Self::FailingKill => None,
        }
    }

    /// The lock of the slot is held until the adapter is gone, so that a revocation at the same time
    /// does not report the end too early. If the kill fails, the child stays in the slot, and a
    /// revocation or the drop of the client tries again.
    async fn kill(&self) -> Result<(), DapError> {
        match self {
            Self::Confined(slot) => {
                let mut guard = slot.lock().await;
                if let Some(child) = guard.as_mut() {
                    child.kill_tree().await.map_err(kill_error)?;
                    *guard = None;
                }
            }
            Self::CleanEnv(slot) => {
                let mut guard = slot.lock().await;
                if let Some(tree) = guard.as_mut() {
                    tree.kill().await.map_err(kill_error)?;
                    *guard = None;
                }
            }
            Self::ConnectedOnly { .. } => {}
            #[cfg(test)]
            Self::FailingKill => {
                return Err(DapError::Io("injected kill failure".to_owned()));
            }
        }
        Ok(())
    }
}

/// Async `Content-Length` DAP wire multiplexer driving one debug adapter transport.
pub struct DapClient {
    adapter_name: String,
    principal: Option<Arc<DapAdapterPrincipal>>,
    config: DapClientConfig,
    connection: Arc<Connection>,
    capabilities: Mutex<DapCapabilities>,
    disposed: AtomicBool,
    pid: Option<u32>,
    process: SupervisedAdapterProcess,
    child_endpoint: Option<ChildConnectEndpoint>,
    #[cfg(unix)]
    owned_socket: Option<OwnedUnixSocket>,
    aux_tasks: Vec<AbortHandle>,
    /// Runs [`Connection::run`], and kills the adapter after that.
    connection_task: AbortHandle,
}

impl DapClient {
    /// Spawn an OS-confined DAP adapter subprocess via [`oms_confinement::spawn_confined_with_stdio`].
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

        let mut child = spawn_confined_with_stdio(&policy, args, ADAPTER_STDIO)?;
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
            None,
            None,
            Vec::new(),
        ))
    }

    /// Spawn an unconfined DAP adapter subprocess as its own process tree (`setpgid(0, 0)`),
    /// which is killed on drop, with a sanitized environment (`env_clear` + explicit allowlist).
    ///
    /// Revoking `principal` kills the process tree. Without a principal only this client can.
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
        let program_path = program.as_ref();
        let mut child = spawn_clean_env(
            program_path,
            args,
            cwd.is_dir().then_some(cwd),
            &config.allowed_env,
            ADAPTER_STDIO,
        )
        .map_err(|error| {
            DapError::Io(format!(
                "failed spawning DAP adapter `{}`: {error}",
                program_path.display()
            ))
        })?;

        let pid = child.id();
        let stdin = child.take_stdin().ok_or_else(|| {
            DapError::TransportClosed("spawned DAP adapter missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            DapError::TransportClosed("spawned DAP adapter missing piped stdout".to_owned())
        })?;

        let tree_slot = Arc::new(Mutex::new(Some(child)));
        if let Some(authority) = &principal {
            authority
                .attach_unconfined_child(Arc::clone(&tree_slot))
                .await?;
        }

        Ok(Self::from_parts(
            adapter_name.into(),
            principal,
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedAdapterProcess::CleanEnv(tree_slot),
            None,
            None,
            Vec::new(),
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor wiring already-validated transport streams and supervision handles"
    )]
    fn from_parts<R>(
        adapter_name: String,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
        writer: BoxAsyncWrite,
        reader: R,
        pid: Option<u32>,
        process: SupervisedAdapterProcess,
        child_endpoint: Option<ChildConnectEndpoint>,
        #[cfg(unix)] owned_socket: Option<OwnedUnixSocket>,
        #[cfg(not(unix))] _owned_socket: Option<()>,
        aux_tasks: Vec<AbortHandle>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let runtime = LiveDapRuntimeState::new(config.max_output_bytes, config.max_buffered_events);
        let (connection, requests) = Connection::new(config.max_frame_bytes, runtime);
        let connection = Arc::new(connection);
        let running = Arc::clone(&connection);
        let adapter = process.clone();
        let max_header_bytes = config.max_header_bytes;
        let reply_timeout = config.request_timeout;
        let connection_task = tokio::spawn(async move {
            let fault = running
                .run(reader, max_header_bytes, writer, requests, reply_timeout)
                .await;
            // Nobody can ask the adapter to end any more. On Windows, a write that ran out of time
            // also goes on until the adapter is gone.
            let fault = adapter.kill().await.map_or_else(
                |error| ConnectionFault::Closed(error.to_string()),
                |()| fault,
            );
            running.end(fault).await;
        })
        .abort_handle();

        Self {
            adapter_name,
            principal,
            config,
            connection,
            capabilities: Mutex::new(DapCapabilities::default()),
            disposed: AtomicBool::new(false),
            pid,
            process,
            child_endpoint,
            #[cfg(unix)]
            owned_socket,
            aux_tasks,
            connection_task,
        }
    }

    /// A client with no adapter behind it, whose kill either succeeds or always fails.
    #[cfg(test)]
    pub(crate) fn without_adapter(kill_fails: bool) -> Self {
        let mut client = Self::over_streams(
            tokio::io::sink(),
            tokio::io::empty(),
            DapClientConfig::for_workspace(Path::new("/")),
        );
        if kill_fails {
            client.process = SupervisedAdapterProcess::FailingKill;
        }
        // Nothing would answer the `disconnect` request, so skip its timeout.
        client.disposed.store(true, Ordering::SeqCst);
        client
    }

    /// A client of an adapter that the test plays itself.
    #[cfg(test)]
    pub(crate) fn over_streams(
        writer: impl AsyncWrite + Unpin + Send + 'static,
        reader: impl AsyncRead + Unpin + Send + 'static,
        config: DapClientConfig,
    ) -> Self {
        Self::from_parts(
            "fake".to_owned(),
            None,
            config,
            Box::new(writer),
            reader,
            None,
            SupervisedAdapterProcess::Confined(Arc::new(Mutex::new(None))),
            None,
            None,
            Vec::new(),
        )
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Local TCP port backing this client when connected over TCP transport.
    pub fn tcp_port(&self) -> Option<u16> {
        match self.child_endpoint {
            Some(ChildConnectEndpoint::Tcp { port, .. }) => Some(port),
            _ => None,
        }
    }

    pub(crate) fn child_endpoint(&self) -> Option<&ChildConnectEndpoint> {
        self.child_endpoint.as_ref()
    }

    pub(crate) fn principal(&self) -> Option<Arc<DapAdapterPrincipal>> {
        self.principal.clone()
    }

    pub(crate) fn client_config(&self) -> &DapClientConfig {
        &self.config
    }

    pub(crate) fn set_start_debugging_handler(&self, handler: StartDebuggingHandler) {
        self.connection.set_start_debugging_handler(handler);
    }

    pub(crate) fn supports_start_debugging(&self) -> bool {
        self.child_endpoint.is_some() && self.connection.has_start_debugging_handler()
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
        let guard = self.connection.runtime.lock().await;
        read(&guard)
    }

    pub(crate) async fn update_runtime<T>(
        &self,
        update: impl FnOnce(&mut LiveDapRuntimeState) -> T,
    ) -> T {
        let mut guard = self.connection.runtime.lock().await;
        update(&mut guard)
    }

    pub async fn buffered_events(&self) -> Vec<DapBufferedEvent> {
        self.with_runtime(|runtime| runtime.events.iter().cloned().collect())
            .await
    }

    pub(crate) fn is_open(&self) -> bool {
        self.check_active().is_ok() && self.connection.check_open().is_ok()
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

    /// Whether the adapter runs without a sandbox.
    pub(crate) fn is_unconfined(&self) -> bool {
        matches!(
            self.process,
            SupervisedAdapterProcess::CleanEnv(_)
                | SupervisedAdapterProcess::ConnectedOnly { unconfined: true }
        )
    }

    /// Send a DAP `request` (`seq`, `type: "request"`, `command`, `arguments`) and await its
    /// correlated `response` (`request_seq == seq`).
    pub async fn send_request(
        &self,
        command: &str,
        arguments: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<Value, DapError> {
        self.begin_request(command, arguments, timeout_override)
            .await?
            .wait()
            .await
    }

    /// Send a request without waiting for its answer.
    pub(crate) async fn begin_request(
        &self,
        command: &str,
        arguments: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<PendingAnswer, DapError> {
        self.check_active()?;
        let timeout = timeout_override.unwrap_or(self.config.request_timeout);
        self.connection
            .begin_request(command, arguments, timeout)
            .await
    }

    /// Wait until the `initialized` event has been received from the adapter.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "wait timeouts are far below u64::MAX milliseconds; only reported in the error"
    )]
    pub async fn wait_for_initialized(&self, timeout: Duration) -> Result<(), DapError> {
        let initialized = async {
            loop {
                let changed = self.connection.changed.notified();
                if self.with_runtime(|runtime| runtime.initialized_seen).await {
                    return Ok(());
                }
                self.connection.check_open()?;
                changed.await;
            }
        };
        tokio::time::timeout(timeout, initialized)
            .await
            .unwrap_or_else(|_elapsed| {
                Err(DapError::Timeout {
                    command: "event:initialized".to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                })
            })
    }

    /// Wait until a new `stopped` event arrives (`stop_epoch > after_epoch`), or the program has
    /// terminated, bounded by `timeout`.
    ///
    /// Returns `(status, timed_out)`.
    ///
    /// # Errors
    ///
    /// [`DapError::ConnectionLost`] if the connection ended before the adapter said either.
    pub async fn wait_for_stop_or_terminate(
        &self,
        after_epoch: u64,
        timeout: Duration,
    ) -> Result<(DapSessionStatus, bool), DapError> {
        let ended = async {
            loop {
                let changed = self.connection.changed.notified();
                let (status, epoch, terminated_seen) = self
                    .with_runtime(|rt| (rt.status, rt.stop_epoch, rt.terminated_seen))
                    .await;
                if status == DapSessionStatus::Terminated && terminated_seen {
                    return Ok(status);
                }
                if let Err(error) = self.connection.check_open() {
                    return Err(DapError::ConnectionLost(error.to_string()));
                }
                if status == DapSessionStatus::Stopped && epoch > after_epoch {
                    return Ok(status);
                }
                changed.await;
            }
        };
        match tokio::time::timeout(timeout, ended).await {
            Ok(ended) => ended.map(|status| (status, false)),
            Err(_elapsed) => Ok((self.with_runtime(|runtime| runtime.status).await, true)),
        }
    }

    /// Send DAP `disconnect` (best effort), close pipes/sockets, and terminate & reap the adapter
    /// process tree.
    ///
    /// An adapter that was revoked or has closed the connection gets no request, because nothing
    /// would answer it. Requests that still wait for an answer fail.
    pub async fn disconnect_and_kill(&self, terminate_debuggee: bool) -> Result<(), DapError> {
        let can_answer = self.check_active().is_ok() && self.connection.check_open().is_ok();
        if !self.disposed.swap(true, Ordering::SeqCst) && can_answer {
            let arguments = json!({
                "restart": false,
                "terminateDebuggee": terminate_debuggee,
            });
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the adapter is killed next, whether it answers or not"
            )]
            let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, async {
                self.connection
                    .begin_request("disconnect", Some(arguments), DISCONNECT_TIMEOUT)
                    .await?
                    .wait()
                    .await
            })
            .await;
        }

        // This also closes the input/socket of the adapter.
        self.connection_task.abort();
        for task in &self.aux_tasks {
            task.abort();
        }
        let killed = self.process.kill().await;
        #[cfg(unix)]
        if let Some(ref owned) = self.owned_socket {
            owned.cleanup();
        }
        self.connection
            .end(ConnectionFault::Closed(
                "the debug session was disconnected".to_owned(),
            ))
            .await;
        killed
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "signature that `map_err` needs"
)]
fn kill_error(error: io::Error) -> DapError {
    DapError::Io(format!("failed to kill the DAP adapter: {error}"))
}

impl Drop for DapClient {
    fn drop(&mut self) {
        // The principal can outlive this client, so the child must leave the shared slot.
        match &self.process {
            SupervisedAdapterProcess::Confined(slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    drop(guard.take());
                }
            }
            SupervisedAdapterProcess::CleanEnv(slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    drop(guard.take());
                }
            }
            SupervisedAdapterProcess::ConnectedOnly { .. } => {}
            #[cfg(test)]
            SupervisedAdapterProcess::FailingKill => {}
        }
        for task in &self.aux_tasks {
            task.abort();
        }
        self.connection_task.abort();
        #[cfg(unix)]
        if let Some(ref owned) = self.owned_socket {
            owned.cleanup();
        }
    }
}
