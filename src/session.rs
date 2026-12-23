//! Multi-session DAP registry & lifecycle orchestrator (`DapSessionManager`),
//! faithful to upstream `oh-my-soup/packages/coding-agent/src/dap/session.ts` & `src/tools/debug.ts`.
//!
//! Enforces:
//! - Multi-session registry keyed by `session_id` (plus per-OMS-[`SessionId`] ownership isolation).
//! - Workspace path containment on `launch.program`, `cwd`, and breakpoint source `file` paths.
//! - Bounded output ring buffer per debug session (`output`).
//! - Clean adapter subprocess termination on `disconnect`, `terminate`, or `Drop`.

mod breakpoints;
mod execution;
mod inspection;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use oms_confinement::ConfinementPolicy;
use oms_contracts::SessionId;
use serde_json::{Value, json};
use tokio::{sync::Mutex, task::JoinSet};

use crate::{
    client::{DapClient, DapClientConfig},
    error::DapError,
    policy::{DapAdapterPrincipal, DapWorkspaceRoot},
    types::{
        DapBreakpointRecord, DapBufferedEvent, DapCapabilities, DapInstructionBreakpointRecord,
        DapSessionStatus, DapSessionSummary,
    },
};

/// Execution backend mode for spawned DAP debug adapter subprocesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DapExecutionMode {
    /// Unconfined process in its own process tree, with a clean environment. The adapter and the
    /// debugged program have the full access of the user, so this must be an explicit choice.
    CleanEnvProcess,
    /// The sandbox of the system with read access to the workspace, and without
    /// network, file writes, subprocesses or `ptrace`. If the system cannot confine the adapter,
    /// it is not started.
    #[default]
    OsConfined,
}

/// How to run one adapter, instead of the way set for all adapters of the manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterRuntime {
    pub execution_mode: DapExecutionMode,
    /// Environment of the adapter. `None` for a minimal one without the user's `HOME` and `PATH`.
    pub env: Option<Vec<(String, String)>>,
}

/// Launch request parameters for [`DapSessionManager::launch`].
#[derive(Debug, Clone)]
pub struct DapLaunchRequest {
    pub dap_session_id: Option<String>,
    pub adapter_name: String,
    pub adapter_program: PathBuf,
    pub adapter_args: Vec<String>,
    pub program: String,
    pub program_args: Vec<String>,
    pub cwd: Option<String>,
    pub stop_on_entry: bool,
    pub accepts_directory_program: bool,
    pub principal: Option<Arc<DapAdapterPrincipal>>,
    pub runtime: Option<AdapterRuntime>,
}

/// Attach request parameters for [`DapSessionManager::attach`].
#[derive(Debug, Clone)]
pub struct DapAttachRequest {
    pub dap_session_id: Option<String>,
    pub adapter_name: String,
    pub adapter_program: PathBuf,
    pub adapter_args: Vec<String>,
    pub pid: Option<u64>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub cwd: Option<String>,
    pub principal: Option<Arc<DapAdapterPrincipal>>,
    pub runtime: Option<AdapterRuntime>,
}

/// What `launch` and `attach` need for a new session.
struct SessionStart {
    dap_session_id: Option<String>,
    adapter_name: String,
    adapter_program: PathBuf,
    adapter_args: Vec<String>,
    principal: Option<Arc<DapAdapterPrincipal>>,
    runtime: Option<AdapterRuntime>,
    cwd: PathBuf,
    /// `None` for `attach`.
    program: Option<PathBuf>,
    command: &'static str,
    arguments: Value,
    /// How long to wait for the program to stop, if it should stop at once.
    first_stop: Option<Duration>,
}

struct ManagedDapSession {
    dap_session_id: String,
    owner_oms_session: SessionId,
    adapter_name: String,
    cwd: PathBuf,
    program: Option<PathBuf>,
    client: Arc<DapClient>,
    source_breakpoints: Mutex<BTreeMap<PathBuf, Vec<DapBreakpointRecord>>>,
    instruction_breakpoints: Mutex<Vec<DapInstructionBreakpointRecord>>,
    /// Held while a breakpoint is changed. A request replaces all breakpoints, so each change has to
    /// know the result of the one before.
    breakpoint_change: Mutex<()>,
}

impl ManagedDapSession {
    /// Whether the adapter started the debugged program. Otherwise the user did, and the program
    /// goes on without the debugger.
    fn launched_program(&self) -> bool {
        self.program.is_some()
    }

    async fn summary(&self) -> DapSessionSummary {
        let (bp_files, bp_count) = {
            let guard = self.source_breakpoints.lock().await;
            let count: usize = guard.values().map(Vec::len).sum();
            (guard.len(), count)
        };
        let ibp_count = self.instruction_breakpoints.lock().await.len();

        self.client
            .with_runtime(|rt| DapSessionSummary {
                session_id: self.dap_session_id.clone(),
                adapter: self.adapter_name.clone(),
                cwd: self.cwd.to_string_lossy().into_owned(),
                program: self
                    .program
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                status: rt.status,
                thread_id: rt.thread_id,
                stop_reason: rt.stop_reason.clone(),
                stop_description: rt.stop_description.clone(),
                hit_breakpoint_ids: rt.hit_breakpoint_ids.clone(),
                breakpoint_files: bp_files,
                breakpoint_count: bp_count,
                instruction_breakpoint_count: ibp_count,
                output_bytes: rt.output_ring.cumulative_bytes(),
                output_truncated: rt.output_ring.is_truncated(),
                exit_code: rt.exit_code,
            })
            .await
    }
}

/// Multi-session DAP registry & protocol coordinator.
pub struct DapSessionManager {
    workspace: DapWorkspaceRoot,
    client_config: DapClientConfig,
    execution_mode: DapExecutionMode,
    sessions: Mutex<BTreeMap<String, Arc<ManagedDapSession>>>,
    active_by_owner: Mutex<BTreeMap<SessionId, String>>,
    next_session_num: AtomicU64,
}

impl DapSessionManager {
    /// Construct a new [`DapSessionManager`] anchored at `workspace_dir`.
    pub fn new(
        workspace_dir: impl AsRef<Path>,
        client_config: DapClientConfig,
        execution_mode: DapExecutionMode,
    ) -> Result<Self, DapError> {
        let workspace = DapWorkspaceRoot::new(workspace_dir)?;
        Ok(Self {
            workspace,
            client_config,
            execution_mode,
            sessions: Mutex::new(BTreeMap::new()),
            active_by_owner: Mutex::new(BTreeMap::new()),
            next_session_num: AtomicU64::new(1),
        })
    }

    pub fn workspace(&self) -> &DapWorkspaceRoot {
        &self.workspace
    }

    /// The requested ID, or a new one, that no session has.
    async fn free_session_id(&self, requested: Option<String>) -> Result<String, DapError> {
        let sessions = self.sessions.lock().await;
        let Some(id) = requested else {
            loop {
                let number = self.next_session_num.fetch_add(1, Ordering::Relaxed);
                let id = format!("dap-session-{number}");
                if !sessions.contains_key(&id) {
                    return Ok(id);
                }
            }
        };
        let id = id.trim();
        if id.is_empty() || id.len() > 128 {
            return Err(DapError::InvalidArgument(
                "session_id must be 1..=128 bytes".to_owned(),
            ));
        }
        if sessions.contains_key(id) {
            return Err(session_exists(id));
        }
        Ok(id.to_owned())
    }

    async fn resolve_session(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Arc<ManagedDapSession>, DapError> {
        let key = match dap_session_id {
            Some(requested) => requested.to_owned(),
            None => self
                .active_by_owner
                .lock()
                .await
                .get(&caller)
                .cloned()
                .ok_or_else(|| {
                    DapError::SessionNotFound(
                        "no active debug session; call `launch` or `attach` first".to_owned(),
                    )
                })?,
        };

        let sess = self
            .sessions
            .lock()
            .await
            .get(&key)
            .cloned()
            .ok_or_else(|| DapError::SessionNotFound(format!("unknown session_id `{key}`")))?;

        if sess.owner_oms_session != caller {
            return Err(DapError::SessionMismatch {
                dap_session_id: key,
                owner: sess.owner_oms_session,
                caller,
            });
        }
        Ok(sess)
    }

    /// ID of the session that a call reaches, and whether its adapter runs without a sandbox.
    pub(crate) async fn call_target(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<(String, bool), DapError> {
        let session = self.resolve_session(caller, dap_session_id).await?;
        Ok((
            session.dap_session_id.clone(),
            session.client.is_unconfined(),
        ))
    }

    /// Whether a call can reach an adapter without a sandbox, for any caller. `None` if there is no
    /// such session yet, or another call is changing the sessions.
    pub(crate) fn may_reach_unconfined(&self, dap_session_id: Option<&str>) -> Option<bool> {
        let sessions = self.sessions.try_lock().ok()?;
        match dap_session_id {
            Some(id) => sessions
                .get(id)
                .map(|session| session.client.is_unconfined()),
            None if sessions.is_empty() => None,
            None => Some(
                sessions
                    .values()
                    .any(|session| session.client.is_unconfined()),
            ),
        }
    }

    async fn spawn_adapter_client(
        &self,
        adapter_name: &str,
        cwd: &Path,
        adapter_program: &Path,
        adapter_args: &[String],
        principal: Option<Arc<DapAdapterPrincipal>>,
        runtime: Option<AdapterRuntime>,
    ) -> Result<Arc<DapClient>, DapError> {
        let mut client_config = self.client_config.clone();
        let mut execution_mode = self.execution_mode;
        if let Some(runtime) = runtime {
            execution_mode = runtime.execution_mode;
            if let Some(env) = runtime.env {
                client_config.allowed_env = env;
            }
        }
        let client = match execution_mode {
            DapExecutionMode::CleanEnvProcess => {
                DapClient::spawn_clean_env(
                    adapter_name,
                    cwd,
                    adapter_program,
                    adapter_args,
                    principal,
                    client_config,
                )
                .await?
            }
            DapExecutionMode::OsConfined => {
                let principal = principal.ok_or_else(|| DapError::CapabilityDenied {
                    action: "spawn_dap_adapter".to_owned(),
                    reason: "OsConfined DAP mode requires an attenuated DapAdapterPrincipal"
                        .to_owned(),
                })?;
                let mut policy =
                    ConfinementPolicy::new(adapter_program, principal.auth_domain.as_str())
                        .with_allow_network(principal.granted_caps.flags.network_connect)
                        .with_allow_subprocess(false)
                        .with_allowed_env(client_config.allowed_env.clone());
                if self.workspace.as_path().is_dir() {
                    policy = policy
                        .with_read_only_path(self.workspace.as_path())
                        .with_working_dir(cwd);
                }
                DapClient::spawn_confined(
                    adapter_name,
                    principal,
                    policy,
                    adapter_args,
                    client_config,
                )
                .await?
            }
        };
        Ok(Arc::new(client))
    }

    async fn initialize_adapter(&self, client: &DapClient) -> Result<DapCapabilities, DapError> {
        let body = client
            .send_request(
                "initialize",
                Some(json!({
                    "clientID": "oms-tool-dap",
                    "clientName": "OMS v2 Confined DAP Client",
                    "adapterID": client.adapter_name(),
                    "pathFormat": "path",
                    "linesStartAt1": true,
                    "columnsStartAt1": true,
                    "supportsVariableType": true,
                    "supportsMemoryReferences": true,
                })),
                None,
            )
            .await?;

        let caps: DapCapabilities = if body.is_null() {
            DapCapabilities::default()
        } else {
            serde_json::from_value(body).unwrap_or_default()
        };
        client.set_capabilities(caps.clone()).await;
        Ok(caps)
    }

    /// Launch a workspace-contained program under a new managed DAP debug session.
    pub async fn launch(
        &self,
        caller: SessionId,
        req: DapLaunchRequest,
    ) -> Result<DapSessionSummary, DapError> {
        // Validate `cwd` and `launch.program` workspace containment BEFORE spawning!
        let cwd = self.resolve_cwd(req.cwd.as_deref())?;
        let program = self
            .workspace
            .resolve_launch_program(&req.program, req.accepts_directory_program)?;
        let arguments = json!({
            "request": "launch",
            "program": program.to_string_lossy(),
            "args": req.program_args,
            "cwd": cwd.to_string_lossy(),
            "stopOnEntry": req.stop_on_entry,
        });
        self.start_session(
            caller,
            SessionStart {
                dap_session_id: req.dap_session_id,
                adapter_name: req.adapter_name,
                adapter_program: req.adapter_program,
                adapter_args: req.adapter_args,
                principal: req.principal,
                runtime: req.runtime,
                cwd,
                program: Some(program),
                command: "launch",
                arguments,
                first_stop: req.stop_on_entry.then_some(Duration::from_secs(2)),
            },
        )
        .await
    }

    /// Attach to a target process or port under a new managed DAP debug session.
    pub async fn attach(
        &self,
        caller: SessionId,
        req: DapAttachRequest,
    ) -> Result<DapSessionSummary, DapError> {
        if req.pid.is_none() && req.port.is_none() {
            return Err(DapError::InvalidArgument(
                "attach requires `pid` or `port`".to_owned(),
            ));
        }
        if req.pid == Some(0) {
            return Err(DapError::InvalidArgument(
                "attach `pid` must be >= 1 (`pid=0` is forbidden)".to_owned(),
            ));
        }
        if req.port == Some(0) {
            return Err(DapError::InvalidArgument(
                "attach `port` must be >= 1 (`port=0` is forbidden)".to_owned(),
            ));
        }
        if let Some(ref raw_host) = req.host {
            validate_attach_host(raw_host)?;
        }
        let cwd = self.resolve_cwd(req.cwd.as_deref())?;
        let arguments = json!({
            "request": "attach",
            "pid": req.pid,
            "host": req.host,
            "port": req.port,
            "cwd": cwd.to_string_lossy(),
        });
        self.start_session(
            caller,
            SessionStart {
                dap_session_id: req.dap_session_id,
                adapter_name: req.adapter_name,
                adapter_program: req.adapter_program,
                adapter_args: req.adapter_args,
                principal: req.principal,
                runtime: req.runtime,
                cwd,
                program: None,
                command: "attach",
                arguments,
                first_stop: Some(Duration::from_millis(250)),
            },
        )
        .await
    }

    fn resolve_cwd(&self, requested: Option<&str>) -> Result<PathBuf, DapError> {
        match requested {
            Some(raw_cwd) => self.workspace.resolve_contained_path(raw_cwd),
            None => Ok(self.workspace.as_path().to_path_buf()),
        }
    }

    async fn start_session(
        &self,
        caller: SessionId,
        start: SessionStart,
    ) -> Result<DapSessionSummary, DapError> {
        let dap_session_id = self.free_session_id(start.dap_session_id).await?;
        let client = self
            .spawn_adapter_client(
                &start.adapter_name,
                &start.cwd,
                &start.adapter_program,
                &start.adapter_args,
                start.principal,
                start.runtime,
            )
            .await?;
        let session = Arc::new(ManagedDapSession {
            dap_session_id,
            owner_oms_session: caller,
            adapter_name: start.adapter_name,
            cwd: start.cwd,
            program: start.program,
            client,
            source_breakpoints: Mutex::new(BTreeMap::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
            breakpoint_change: Mutex::new(()),
        });

        let started = async {
            self.start_debuggee(
                &session.client,
                start.command,
                start.arguments,
                start.first_stop,
            )
            .await?;
            self.register_session(&session).await
        };
        if let Err(error) = started.await {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the error of the start is the one to report"
            )]
            let _ = session
                .client
                .disconnect_and_kill(session.launched_program())
                .await;
            return Err(error);
        }
        Ok(session.summary().await)
    }

    /// Send `launch` or `attach` and complete the configuration of the adapter.
    ///
    /// Many adapters, such as debugpy, answer the request only after `configurationDone`. Others
    /// send `initialized` only after their answer. So the answer and the event are awaited together.
    async fn start_debuggee(
        &self,
        client: &DapClient,
        command: &str,
        arguments: Value,
        first_stop: Option<Duration>,
    ) -> Result<(), DapError> {
        let capabilities = self.initialize_adapter(client).await?;
        let started = client.begin_request(command, Some(arguments), None).await?;
        let configure = async {
            client
                .wait_for_initialized(self.client_config.request_timeout)
                .await?;
            if capabilities.supports_configuration_done_request {
                client
                    .send_request("configurationDone", Some(json!({})), None)
                    .await?;
            }
            Ok(())
        };
        // The answer comes first, because it says more about a failure.
        tokio::try_join!(biased; started.wait(), configure)?;

        if let Some(timeout) = first_stop {
            client.wait_for_stop_or_terminate(0, timeout).await?;
        }
        client
            .update_runtime(|runtime| {
                if matches!(
                    runtime.status,
                    DapSessionStatus::Launching | DapSessionStatus::Configuring
                ) {
                    runtime.status = DapSessionStatus::Running;
                }
            })
            .await;
        Ok(())
    }

    /// Make the session known and active. Another call may have taken its ID during the start.
    async fn register_session(&self, session: &Arc<ManagedDapSession>) -> Result<(), DapError> {
        let mut sessions = self.sessions.lock().await;
        if sessions.contains_key(&session.dap_session_id) {
            return Err(session_exists(&session.dap_session_id));
        }
        sessions.insert(session.dap_session_id.clone(), Arc::clone(session));
        drop(sessions);
        self.active_by_owner
            .lock()
            .await
            .insert(session.owner_oms_session, session.dap_session_id.clone());
        Ok(())
    }

    /// Return buffered raw DAP events captured on the session (`initialized`, `stopped`, `output`, `terminated`, `breakpoint`).
    pub async fn buffered_events(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Vec<DapBufferedEvent>, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        Ok(sess.client.buffered_events().await)
    }

    /// OS PID of the adapter subprocess backing `dap_session_id` (if active).
    pub async fn adapter_pid(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Option<u32>, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        Ok(sess.client.pid())
    }

    /// Read-only `sessions`: list all managed DAP sessions belonging to `caller`.
    pub async fn list_sessions(&self, caller: SessionId) -> Vec<DapSessionSummary> {
        let owned: Vec<Arc<ManagedDapSession>> = self
            .sessions
            .lock()
            .await
            .values()
            .filter(|session| session.owner_oms_session == caller)
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(owned.len());
        for session in owned {
            out.push(session.summary().await);
        }
        out
    }

    /// Terminate debuggee (`terminate` if supported) and cleanly disconnect & kill adapter subprocess.
    pub async fn terminate(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Option<DapSessionSummary>, DapError> {
        let sess = match self.resolve_session(caller, dap_session_id).await {
            Ok(found) => found,
            Err(DapError::SessionNotFound(_)) => return Ok(None),
            Err(other) => return Err(other),
        };
        if sess.client.capabilities().await.supports_terminate_request {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "`terminate` is advisory; the disconnect below kills the adapter"
            )]
            let _ = sess
                .client
                .send_request(
                    "terminate",
                    Some(json!({ "restart": false })),
                    Some(Duration::from_millis(800)),
                )
                .await;
        }
        let summary = self
            .disconnect(caller, Some(&sess.dap_session_id), true)
            .await?;
        Ok(Some(summary))
    }

    /// End the debug session. A program that the session launched ends with it, and one that it
    /// attached to goes on.
    pub(crate) async fn leave(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<DapSessionSummary, DapError> {
        let session = self.resolve_session(caller, dap_session_id).await?;
        self.disconnect(
            caller,
            Some(&session.dap_session_id),
            session.launched_program(),
        )
        .await
    }

    /// Disconnect from the DAP adapter, remove the session from the active registry, and
    /// terminate & reap the adapter subprocess cleanly.
    ///
    /// The session is removed even if the adapter cannot be killed; the error is still returned.
    pub async fn disconnect(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        terminate_debuggee: bool,
    ) -> Result<DapSessionSummary, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let killed = sess.client.disconnect_and_kill(terminate_debuggee).await;
        let summary = sess.summary().await;

        self.sessions.lock().await.remove(&sess.dap_session_id);
        let mut active_guard = self.active_by_owner.lock().await;
        if active_guard.get(&caller).map(String::as_str) == Some(sess.dap_session_id.as_str()) {
            active_guard.remove(&caller);
            // Fall back to another remaining session owned by `caller` if any exist.
            let next_active = self
                .sessions
                .lock()
                .await
                .values()
                .find(|session| session.owner_oms_session == caller)
                .map(|session| session.dap_session_id.clone());
            if let Some(next_id) = next_active {
                active_guard.insert(caller, next_id);
            }
        }

        killed.map(|()| summary)
    }

    /// Shut down and terminate all managed DAP adapter subprocesses across all sessions. Programs
    /// that a session attached to go on.
    pub async fn shutdown_all(&self) {
        let drained: Vec<Arc<ManagedDapSession>> = {
            let mut guard = self.sessions.lock().await;
            let list = guard.values().cloned().collect();
            guard.clear();
            list
        };
        self.active_by_owner.lock().await.clear();
        // At the same time, because each adapter may need a moment to end.
        let mut shutdowns = JoinSet::new();
        for session in drained {
            shutdowns.spawn(async move {
                session
                    .client
                    .disconnect_and_kill(session.launched_program())
                    .await
            });
        }
        while shutdowns.join_next().await.is_some() {}
    }
}

fn session_exists(id: &str) -> DapError {
    DapError::InvalidArgument(format!("DAP session `{id}` already exists"))
}

fn validate_attach_host(raw: &str) -> Result<(), DapError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(DapError::InvalidArgument(
            "attach `host` must be 1..=255 characters".to_owned(),
        ));
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(DapError::InvalidArgument(
            "attach `host` must not contain whitespace or control characters".to_owned(),
        ));
    }
    if raw.starts_with('-') {
        return Err(DapError::InvalidArgument(
            "attach `host` must not start with `-`".to_owned(),
        ));
    }
    if !raw
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(DapError::InvalidArgument(format!(
            "attach `host` `{raw}` contains forbidden characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{client::fake_adapter::FakeAdapter, framing::DapWireMessage};

    const CALLER: SessionId = SessionId::new(1);

    /// Longer than any step here takes.
    const DEADLINE: Duration = Duration::from_secs(10);

    fn manager() -> DapSessionManager {
        let workspace = std::env::temp_dir();
        DapSessionManager::new(
            &workspace,
            DapClientConfig::for_workspace(&workspace),
            DapExecutionMode::OsConfined,
        )
        .expect("session manager")
    }

    /// `program` is `None` for a session that attached to one.
    async fn register(
        mgr: &DapSessionManager,
        dap_session_id: &str,
        program: Option<&str>,
        client: DapClient,
    ) {
        let session = Arc::new(ManagedDapSession {
            dap_session_id: dap_session_id.to_owned(),
            owner_oms_session: CALLER,
            adapter_name: "fake".to_owned(),
            cwd: PathBuf::from("/"),
            program: program.map(PathBuf::from),
            client: Arc::new(client),
            source_breakpoints: Mutex::new(BTreeMap::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
            breakpoint_change: Mutex::new(()),
        });
        mgr.register_session(&session).await.expect("a free ID");
    }

    fn connect() -> (FakeAdapter, DapClient) {
        FakeAdapter::connect(4096, DapClientConfig::for_workspace(Path::new("/")))
    }

    /// A stopped session whose adapter the test plays.
    async fn stopped_session(mgr: &DapSessionManager) -> FakeAdapter {
        let (mut adapter, client) = connect();
        adapter
            .send_event("stopped", json!({ "reason": "breakpoint", "threadId": 4 }))
            .await;
        let stop = client
            .wait_for_stop_or_terminate(0, DEADLINE)
            .await
            .expect("the adapter is there");
        assert_eq!(stop, (DapSessionStatus::Stopped, false));
        register(mgr, "stopped", Some("/app"), client).await;
        adapter
    }

    #[tokio::test]
    async fn a_refused_resume_leaves_the_program_stopped() {
        let mgr = manager();
        let mut adapter = stopped_session(&mgr).await;
        let (resumed, _) = tokio::join!(
            mgr.continue_exec(CALLER, None, Some(9), Duration::ZERO),
            adapter.answer("continue", Err("no thread 9")),
        );
        assert!(
            matches!(&resumed, Err(DapError::AdapterCommandFailed { .. })),
            "{resumed:?}"
        );
        let listed = mgr.list_sessions(CALLER).await;
        assert_eq!(listed[0].status, DapSessionStatus::Stopped);
        assert_eq!(listed[0].stop_reason.as_deref(), Some("breakpoint"));
    }

    #[tokio::test]
    async fn a_running_program_has_no_stop_reason() {
        let mgr = manager();
        let mut adapter = stopped_session(&mgr).await;
        let (resumed, _) = tokio::join!(
            mgr.continue_exec(CALLER, None, None, Duration::ZERO),
            adapter.answer("continue", Ok(json!({}))),
        );
        let resumed = resumed.expect("continue");
        assert!(resumed.timed_out);
        assert_eq!(resumed.state, DapSessionStatus::Running);
        assert_eq!(resumed.snapshot.stop_reason, None);
    }

    #[tokio::test]
    async fn the_answer_to_a_cancelled_resume_still_counts() {
        for (answer, status, stop_reason) in [
            (
                Err("no thread 4"),
                DapSessionStatus::Stopped,
                Some("breakpoint"),
            ),
            (Ok(json!({})), DapSessionStatus::Running, None),
        ] {
            let mgr = manager();
            let mut adapter = stopped_session(&mgr).await;
            tokio::select! {
                resumed = mgr.continue_exec(CALLER, None, None, DEADLINE) => {
                    panic!("nobody has read the answer yet: {resumed:?}")
                }
                _ = adapter.answer("continue", answer) => {}
            }

            // Answers are read in their order.
            let (threads, _) = tokio::join!(
                mgr.threads(CALLER, None),
                adapter.answer("threads", Ok(json!({ "threads": [] }))),
            );
            threads.expect("the session goes on");
            let listed = mgr.list_sessions(CALLER).await;
            assert_eq!(listed[0].status, status);
            assert_eq!(listed[0].stop_reason.as_deref(), stop_reason);
        }
    }

    #[tokio::test]
    async fn a_stop_that_comes_before_the_answer_to_a_resume_counts() {
        let mgr = manager();
        let mut adapter = stopped_session(&mgr).await;
        let (resumed, ()) = tokio::join!(mgr.step_over(CALLER, None, None, DEADLINE), async {
            let (request_seq, command, _) = adapter.next_request().await.expect("a request");
            adapter
                .send_event("stopped", json!({ "reason": "step" }))
                .await;
            adapter
                .send(&DapWireMessage::Response {
                    seq: 0,
                    request_seq,
                    success: true,
                    command,
                    message: None,
                    body: None,
                })
                .await;
        });
        let resumed = resumed.expect("next");
        assert_eq!(resumed.state, DapSessionStatus::Stopped);
        assert_eq!(resumed.snapshot.stop_reason.as_deref(), Some("step"));
    }

    #[tokio::test]
    async fn a_lost_connection_is_not_the_end_of_the_program() {
        for command in ["continue", "pause"] {
            for has_terminated in [true, false] {
                let mgr = manager();
                let mut adapter = stopped_session(&mgr).await;
                let play = async {
                    adapter.answer(command, Ok(json!({}))).await;
                    if has_terminated {
                        adapter.send_event("terminated", json!({})).await;
                    }
                    drop(adapter);
                };
                let result = if command == "pause" {
                    let (paused, ()) = tokio::join!(mgr.pause(CALLER, None, None, DEADLINE), play);
                    paused.map(|summary| summary.status)
                } else {
                    let (resumed, ()) =
                        tokio::join!(mgr.continue_exec(CALLER, None, None, DEADLINE), play);
                    resumed.map(|outcome| outcome.state)
                };
                if has_terminated {
                    let status = result.expect("the adapter said what happened");
                    assert_eq!(status, DapSessionStatus::Terminated);
                } else {
                    assert!(
                        matches!(&result, Err(DapError::ConnectionLost(_))),
                        "{command}: {result:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn an_answer_that_cannot_be_read_is_not_an_empty_list() {
        let mgr = manager();
        let mut adapter = stopped_session(&mgr).await;
        let (threads, _) = tokio::join!(
            mgr.threads(CALLER, None),
            adapter.answer(
                "threads",
                Ok(json!({ "threads": [{ "id": -1, "name": "x" }] }))
            ),
        );
        assert!(
            matches!(&threads, Err(DapError::Protocol(reason)) if reason.contains("threads")),
            "{threads:?}"
        );
    }

    #[tokio::test]
    async fn only_a_launched_program_ends_with_its_session() {
        for (program, is_ended) in [(Some("/app"), true), (None, false)] {
            let mgr = manager();
            let (mut adapter, client) = connect();
            register(&mgr, "one", program, client).await;
            let (left, arguments) = tokio::join!(
                mgr.leave(CALLER, None),
                adapter.answer("disconnect", Ok(Value::Null)),
            );
            left.expect("disconnect");
            assert_eq!(arguments["terminateDebuggee"], is_ended);

            let (mut adapter, client) = connect();
            register(&mgr, "two", program, client).await;
            let ((), arguments) = tokio::join!(
                mgr.shutdown_all(),
                adapter.answer("disconnect", Ok(Value::Null)),
            );
            assert_eq!(arguments["terminateDebuggee"], is_ended);
        }
    }

    #[tokio::test]
    async fn disconnect_removes_the_session_when_the_kill_fails() {
        let mgr = manager();
        for (name, kill_fails) in [("healthy", false), ("failing", true)] {
            let client = DapClient::without_adapter(kill_fails);
            register(&mgr, name, Some("/app"), client).await;
        }

        let error = mgr
            .disconnect(CALLER, None, true)
            .await
            .expect_err("the kill failure must be reported");
        assert!(matches!(&error, DapError::Io(reason) if reason == "injected kill failure"));

        let listed = mgr.list_sessions(CALLER).await;
        assert_eq!(listed.len(), 1, "the failed session must be gone");
        assert_eq!(listed[0].session_id, "healthy");

        let next = mgr
            .disconnect(CALLER, None, true)
            .await
            .expect("the remaining session must have become active");
        assert_eq!(next.session_id, "healthy");
    }
}
