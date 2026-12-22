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
use serde_json::json;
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

struct ManagedDapSession {
    dap_session_id: String,
    owner_oms_session: SessionId,
    adapter_name: String,
    cwd: PathBuf,
    program: Option<PathBuf>,
    client: Arc<DapClient>,
    source_breakpoints: Mutex<BTreeMap<PathBuf, Vec<DapBreakpointRecord>>>,
    instruction_breakpoints: Mutex<Vec<DapInstructionBreakpointRecord>>,
}

impl ManagedDapSession {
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

    fn allocate_session_id(&self, requested: Option<String>) -> Result<String, DapError> {
        if let Some(id) = requested {
            let trimmed = id.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                return Err(DapError::InvalidArgument(
                    "session_id must be 1..=128 bytes".to_owned(),
                ));
            }
            Ok(trimmed.to_owned())
        } else {
            let number = self.next_session_num.fetch_add(1, Ordering::Relaxed);
            Ok(format!("dap-session-{number}"))
        }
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
        // 1. Validate `cwd` and `launch.program` workspace containment BEFORE spawning!
        let resolved_cwd = match req.cwd.as_deref() {
            Some(raw_cwd) => self.workspace.resolve_contained_path(raw_cwd)?,
            None => self.workspace.as_path().to_path_buf(),
        };
        let resolved_program = self
            .workspace
            .resolve_launch_program(&req.program, req.accepts_directory_program)?;

        let session_id = self.allocate_session_id(req.dap_session_id)?;
        if self.sessions.lock().await.contains_key(&session_id) {
            return Err(DapError::InvalidArgument(format!(
                "DAP session `{session_id}` already exists"
            )));
        }

        let client = self
            .spawn_adapter_client(
                &req.adapter_name,
                &resolved_cwd,
                &req.adapter_program,
                &req.adapter_args,
                req.principal,
                req.runtime,
            )
            .await?;

        let start_res: Result<(), DapError> = async {
            let caps = self.initialize_adapter(&client).await?;
            let pre_epoch = client.with_runtime(|rt| rt.stop_epoch).await;

            client
                .send_request(
                    "launch",
                    Some(json!({
                        "request": "launch",
                        "program": resolved_program.to_string_lossy(),
                        "args": req.program_args,
                        "cwd": resolved_cwd.to_string_lossy(),
                        "stopOnEntry": req.stop_on_entry,
                    })),
                    None,
                )
                .await?;

            client
                .wait_for_initialized(self.client_config.request_timeout)
                .await?;

            if caps.supports_configuration_done_request {
                client
                    .send_request("configurationDone", Some(json!({})), None)
                    .await?;
            }

            if req.stop_on_entry {
                client
                    .wait_for_stop_or_terminate(pre_epoch, Duration::from_secs(2))
                    .await;
            } else {
                client.with_runtime(|_| {}).await;
                let current = client.with_runtime(|rt| rt.status).await;
                if matches!(
                    current,
                    DapSessionStatus::Launching | DapSessionStatus::Configuring
                ) {
                    client
                        .update_runtime(|runtime| runtime.status = DapSessionStatus::Running)
                        .await;
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = start_res {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the launch error is the one to report"
            )]
            let _ = client.disconnect_and_kill(true).await;
            return Err(err);
        }

        let managed = Arc::new(ManagedDapSession {
            dap_session_id: session_id.clone(),
            owner_oms_session: caller,
            adapter_name: req.adapter_name,
            cwd: resolved_cwd,
            program: Some(resolved_program),
            client,
            source_breakpoints: Mutex::new(BTreeMap::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
        });

        let summary = managed.summary().await;
        self.sessions
            .lock()
            .await
            .insert(session_id.clone(), managed);
        self.active_by_owner.lock().await.insert(caller, session_id);
        Ok(summary)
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
        let resolved_cwd = match req.cwd.as_deref() {
            Some(raw_cwd) => self.workspace.resolve_contained_path(raw_cwd)?,
            None => self.workspace.as_path().to_path_buf(),
        };

        let session_id = self.allocate_session_id(req.dap_session_id)?;
        if self.sessions.lock().await.contains_key(&session_id) {
            return Err(DapError::InvalidArgument(format!(
                "DAP session `{session_id}` already exists"
            )));
        }

        let client = self
            .spawn_adapter_client(
                &req.adapter_name,
                &resolved_cwd,
                &req.adapter_program,
                &req.adapter_args,
                req.principal,
                req.runtime,
            )
            .await?;

        let start_res: Result<(), DapError> = async {
            let caps = self.initialize_adapter(&client).await?;
            let pre_epoch = client.with_runtime(|rt| rt.stop_epoch).await;

            client
                .send_request(
                    "attach",
                    Some(json!({
                        "request": "attach",
                        "pid": req.pid,
                        "host": req.host,
                        "port": req.port,
                        "cwd": resolved_cwd.to_string_lossy(),
                    })),
                    None,
                )
                .await?;

            client
                .wait_for_initialized(self.client_config.request_timeout)
                .await?;

            if caps.supports_configuration_done_request {
                client
                    .send_request("configurationDone", Some(json!({})), None)
                    .await?;
            }
            client
                .wait_for_stop_or_terminate(pre_epoch, Duration::from_millis(250))
                .await;
            Ok(())
        }
        .await;

        if let Err(err) = start_res {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the attach error is the one to report"
            )]
            let _ = client.disconnect_and_kill(false).await;
            return Err(err);
        }

        let managed = Arc::new(ManagedDapSession {
            dap_session_id: session_id.clone(),
            owner_oms_session: caller,
            adapter_name: req.adapter_name,
            cwd: resolved_cwd,
            program: None,
            client,
            source_breakpoints: Mutex::new(BTreeMap::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
        });

        let summary = managed.summary().await;
        self.sessions
            .lock()
            .await
            .insert(session_id.clone(), managed);
        self.active_by_owner.lock().await.insert(caller, session_id);
        Ok(summary)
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

    /// Shut down and terminate all managed DAP adapter subprocesses across all sessions.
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
            shutdowns.spawn(async move { session.client.disconnect_and_kill(true).await });
        }
        while shutdowns.join_next().await.is_some() {}
    }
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

    async fn register(
        mgr: &DapSessionManager,
        caller: SessionId,
        dap_session_id: &str,
        kill_fails: bool,
    ) {
        let session = Arc::new(ManagedDapSession {
            dap_session_id: dap_session_id.to_owned(),
            owner_oms_session: caller,
            adapter_name: "fake".to_owned(),
            cwd: PathBuf::from("/"),
            program: None,
            client: Arc::new(DapClient::without_adapter(kill_fails)),
            source_breakpoints: Mutex::new(BTreeMap::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
        });
        mgr.sessions
            .lock()
            .await
            .insert(dap_session_id.to_owned(), session);
        mgr.active_by_owner
            .lock()
            .await
            .insert(caller, dap_session_id.to_owned());
    }

    #[tokio::test]
    async fn disconnect_removes_the_session_when_the_kill_fails() {
        let caller = SessionId::new(1);
        let workspace = std::env::temp_dir();
        let mgr = DapSessionManager::new(
            &workspace,
            DapClientConfig::for_workspace(&workspace),
            DapExecutionMode::OsConfined,
        )
        .expect("session manager");
        register(&mgr, caller, "healthy", false).await;
        register(&mgr, caller, "failing", true).await;

        let error = mgr
            .disconnect(caller, None, true)
            .await
            .expect_err("the kill failure must be reported");
        assert!(matches!(&error, DapError::Io(reason) if reason == "injected kill failure"));

        let listed = mgr.list_sessions(caller).await;
        assert_eq!(listed.len(), 1, "the failed session must be gone");
        assert_eq!(listed[0].session_id, "healthy");

        let next = mgr
            .disconnect(caller, None, true)
            .await
            .expect("the remaining session must have become active");
        assert_eq!(next.session_id, "healthy");
    }
}
