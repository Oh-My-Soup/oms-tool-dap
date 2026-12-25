//! Multi-session DAP registry & lifecycle orchestrator (`DapSessionManager`),
//! faithful to upstream `oh-my-soup/packages/coding-agent/src/dap/session.ts` & `src/tools/debug.ts`.
//!
//! Enforces:
//! - Multi-session registry keyed by `session_id` (plus per-OMS-[`SessionId`] ownership isolation).
//! - Workspace path containment on `launch.program`, `cwd`, and breakpoint source `file` paths.
//! - Stdio, localhost TCP (SSRF-safe), and Unix domain socket (`#[cfg(unix)]`) DAP transports.
//! - Reverse-request `startDebugging` child-session trees with bounded depth/count and synchronized
//!   parent-child teardown.
//! - Bounded output ring buffer per debug session (`output`).
//! - Clean adapter subprocess termination on `disconnect`, `terminate`, or `Drop`.

mod breakpoints;
mod children;
mod execution;
mod inspection;
mod spawner;
#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use oms_contracts::SessionId;
use serde_json::{Value, json};
use tokio::{sync::Mutex, task::JoinSet};

use self::spawner::validate_attach_host;
use crate::{
    client::{DapClient, DapClientConfig},
    error::DapError,
    policy::{DapAdapterPrincipal, DapWorkspaceRoot},
    types::{
        DEFAULT_MAX_CHILD_SESSION_DEPTH, DEFAULT_MAX_CHILD_SESSIONS_PER_TREE, DapBreakpointRecord,
        DapBufferedEvent, DapCapabilities, DapDataBreakpointRecord, DapFunctionBreakpointRecord,
        DapInstructionBreakpointRecord, DapSessionStatus, DapSessionSummary, DapTransport,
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
    transport: DapTransport,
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

pub(super) struct ManagedDapSession {
    pub(super) dap_session_id: String,
    pub(super) owner_oms_session: SessionId,
    pub(super) adapter_name: String,
    pub(super) cwd: PathBuf,
    pub(super) program: Option<PathBuf>,
    pub(super) client: Arc<DapClient>,
    pub(super) parent_session_id: Option<String>,
    pub(super) root_session_id: String,
    pub(super) depth: usize,
    pub(super) child_session_ids: Mutex<Vec<String>>,
    pub(super) pending_children: AtomicUsize,
    pub(super) tearing_down: AtomicBool,
    pub(super) source_breakpoints: Mutex<BTreeMap<PathBuf, Vec<DapBreakpointRecord>>>,
    pub(super) function_breakpoints: Mutex<Vec<DapFunctionBreakpointRecord>>,
    pub(super) instruction_breakpoints: Mutex<Vec<DapInstructionBreakpointRecord>>,
    pub(super) data_breakpoints: Mutex<Vec<DapDataBreakpointRecord>>,
    /// Tree-wide lock shared by the root session and all of its `startDebugging` descendants,
    /// serializing breakpoint mutations and peer propagation without lock-order deadlocks.
    pub(super) tree_breakpoint_change: Arc<Mutex<()>>,
    /// Set once the session has completed initial breakpoint replay and is ready to receive
    /// propagated breakpoint updates from tree peers.
    pub(super) ready_for_breakpoints: AtomicBool,
}

impl ManagedDapSession {
    /// Whether the adapter started the debugged program. Otherwise the user did, and the program
    /// goes on without the debugger.
    pub(super) fn launched_program(&self) -> bool {
        self.program.is_some()
    }

    pub(super) fn is_tearing_down(&self) -> bool {
        self.tearing_down.load(Ordering::SeqCst)
    }

    pub(super) fn mark_tearing_down(&self) {
        self.tearing_down.store(true, Ordering::SeqCst);
    }

    pub(super) async fn summary(&self) -> DapSessionSummary {
        let (bp_files, bp_count) = {
            let guard = self.source_breakpoints.lock().await;
            let count: usize = guard.values().map(Vec::len).sum();
            (guard.len(), count)
        };
        let fn_bp_count = self.function_breakpoints.lock().await.len();
        let ibp_count = self.instruction_breakpoints.lock().await.len();
        let dbp_count = self.data_breakpoints.lock().await.len();
        let child_ids = self.child_session_ids.lock().await.clone();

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
                instruction_pointer_reference: rt.instruction_pointer_reference.clone(),
                breakpoint_files: bp_files,
                breakpoint_count: bp_count,
                function_breakpoint_count: fn_bp_count,
                instruction_breakpoint_count: ibp_count,
                data_breakpoint_count: dbp_count,
                output_bytes: rt.output_ring.cumulative_bytes(),
                output_truncated: rt.output_ring.is_truncated(),
                exit_code: rt.exit_code,
                parent_session_id: self.parent_session_id.clone(),
                child_session_ids: child_ids,
            })
            .await
    }
}

pub(super) struct SessionRegistryState {
    pub(super) workspace: DapWorkspaceRoot,
    pub(super) client_config: DapClientConfig,
    pub(super) execution_mode: DapExecutionMode,
    pub(super) max_child_depth: AtomicUsize,
    pub(super) max_children_per_tree: AtomicUsize,
    pub(super) sessions: Mutex<BTreeMap<String, Arc<ManagedDapSession>>>,
    /// Parent sessions currently completing `launch`/`attach` handshake (visible to
    /// `startDebugging` reverse requests, hidden from `list_sessions` until ready).
    pub(super) starting_parents: Mutex<BTreeMap<String, Arc<ManagedDapSession>>>,
    pub(super) active_by_owner: Mutex<BTreeMap<SessionId, String>>,
    pub(super) next_session_num: AtomicU64,
}

impl SessionRegistryState {
    pub(super) async fn initialize_adapter(
        &self,
        client: &DapClient,
    ) -> Result<DapCapabilities, DapError> {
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
                    "supportsStartDebuggingRequest": client.supports_start_debugging(),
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
}

/// Multi-session DAP registry & protocol coordinator.
pub struct DapSessionManager {
    pub(super) state: Arc<SessionRegistryState>,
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
            state: Arc::new(SessionRegistryState {
                workspace,
                client_config,
                execution_mode,
                max_child_depth: AtomicUsize::new(DEFAULT_MAX_CHILD_SESSION_DEPTH),
                max_children_per_tree: AtomicUsize::new(DEFAULT_MAX_CHILD_SESSIONS_PER_TREE),
                sessions: Mutex::new(BTreeMap::new()),
                starting_parents: Mutex::new(BTreeMap::new()),
                active_by_owner: Mutex::new(BTreeMap::new()),
                next_session_num: AtomicU64::new(1),
            }),
        })
    }

    /// Override maximum `startDebugging` child-session nesting depth and total descendants per
    /// root session tree (`CS-37`).
    pub fn with_child_session_limits(self, max_depth: usize, max_children_per_tree: usize) -> Self {
        self.set_child_session_limits(max_depth, max_children_per_tree);
        self
    }

    /// Update `startDebugging` child-session depth and count bounds.
    pub fn set_child_session_limits(&self, max_depth: usize, max_children_per_tree: usize) {
        self.state
            .max_child_depth
            .store(max_depth, Ordering::Relaxed);
        self.state
            .max_children_per_tree
            .store(max_children_per_tree, Ordering::Relaxed);
    }

    pub fn workspace(&self) -> &DapWorkspaceRoot {
        &self.state.workspace
    }

    /// The requested ID, or a new one, that no session has.
    async fn free_session_id(&self, requested: Option<String>) -> Result<String, DapError> {
        let sessions = self.state.sessions.lock().await;
        let starting = self.state.starting_parents.lock().await;
        let Some(id) = requested else {
            loop {
                let number = self.state.next_session_num.fetch_add(1, Ordering::Relaxed);
                let id = format!("dap-session-{number}");
                if !sessions.contains_key(&id) && !starting.contains_key(&id) {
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
        if sessions.contains_key(id) || starting.contains_key(id) {
            return Err(session_exists(id));
        }
        Ok(id.to_owned())
    }

    pub(super) async fn resolve_session(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Arc<ManagedDapSession>, DapError> {
        let key = match dap_session_id {
            Some(requested) => requested.to_owned(),
            None => self
                .state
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
            .state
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
        let sessions = self.state.sessions.try_lock().ok()?;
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

    /// Launch a workspace-contained program under a new managed DAP debug session (stdio transport).
    pub async fn launch(
        &self,
        caller: SessionId,
        req: DapLaunchRequest,
    ) -> Result<DapSessionSummary, DapError> {
        self.launch_with_transport(caller, req, DapTransport::Stdio)
            .await
    }

    /// Launch a workspace-contained program under a new managed DAP debug session using an
    /// explicit [`DapTransport`] (stdio, localhost TCP, or Unix domain socket).
    pub async fn launch_with_transport(
        &self,
        caller: SessionId,
        req: DapLaunchRequest,
        transport: DapTransport,
    ) -> Result<DapSessionSummary, DapError> {
        // Validate `cwd` and `launch.program` workspace containment BEFORE spawning!
        let cwd = self.resolve_cwd(req.cwd.as_deref())?;
        let program = self
            .state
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
                transport,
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

    /// Attach to a target process or port under a new managed DAP debug session (stdio transport).
    pub async fn attach(
        &self,
        caller: SessionId,
        req: DapAttachRequest,
    ) -> Result<DapSessionSummary, DapError> {
        self.attach_with_transport(caller, req, DapTransport::Stdio)
            .await
    }

    /// Attach to a target process or port under a new managed DAP debug session using an explicit
    /// [`DapTransport`] (stdio, localhost TCP, or Unix domain socket).
    pub async fn attach_with_transport(
        &self,
        caller: SessionId,
        req: DapAttachRequest,
        transport: DapTransport,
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
                transport,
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
            Some(raw_cwd) => self.state.workspace.resolve_contained_path(raw_cwd),
            None => Ok(self.state.workspace.as_path().to_path_buf()),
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
                &start.transport,
                start.principal,
                start.runtime,
            )
            .await?;
        client.set_start_debugging_handler(
            self.state
                .make_start_debugging_handler(dap_session_id.clone()),
        );

        let session = Arc::new(ManagedDapSession {
            dap_session_id: dap_session_id.clone(),
            owner_oms_session: caller,
            adapter_name: start.adapter_name,
            cwd: start.cwd,
            program: start.program,
            client,
            parent_session_id: None,
            root_session_id: dap_session_id.clone(),
            depth: 0,
            child_session_ids: Mutex::new(Vec::new()),
            pending_children: AtomicUsize::new(0),
            tearing_down: AtomicBool::new(false),
            source_breakpoints: Mutex::new(BTreeMap::new()),
            function_breakpoints: Mutex::new(Vec::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
            data_breakpoints: Mutex::new(Vec::new()),
            tree_breakpoint_change: Arc::new(Mutex::new(())),
            ready_for_breakpoints: AtomicBool::new(true),
        });

        // Reserve in `starting_parents` so reverse `startDebugging` during `launch`/`attach`
        // finds the parent, while keeping `list_sessions` blind to incomplete launches.
        {
            let sessions = self.state.sessions.lock().await;
            let mut starting = self.state.starting_parents.lock().await;
            if sessions.contains_key(&dap_session_id) || starting.contains_key(&dap_session_id) {
                drop(starting);
                drop(sessions);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; return duplicate session id error"
                )]
                let _ = session
                    .client
                    .disconnect_and_kill(session.launched_program())
                    .await;
                return Err(session_exists(&dap_session_id));
            }
            starting.insert(dap_session_id.clone(), Arc::clone(&session));
        }

        let started = async {
            self.start_debuggee(
                &session.client,
                start.command,
                start.arguments,
                start.first_stop,
            )
            .await?;
            self.register_starting_session(&session).await
        };
        if let Err(error) = started.await {
            {
                let _sessions = self.state.sessions.lock().await;
                let mut starting = self.state.starting_parents.lock().await;
                session.mark_tearing_down();
                starting.remove(&dap_session_id);
            }
            let orphan_children = session.child_session_ids.lock().await.clone();
            for child_id in orphan_children {
                drop(
                    self.state
                        .teardown_subtree(&child_id, session.launched_program())
                        .await,
                );
            }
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
        let capabilities = self.state.initialize_adapter(client).await?;
        let started = client.begin_request(command, Some(arguments), None).await?;
        let configure = async {
            client
                .wait_for_initialized(self.state.client_config.request_timeout)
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

    /// Make the session known and active. Another call may have taken its ID during the start,
    /// or `shutdown_all()` may have torn it down concurrently.
    #[cfg(test)]
    pub(super) async fn register_session(
        &self,
        session: &Arc<ManagedDapSession>,
    ) -> Result<(), DapError> {
        self.register_session_inner(session, false).await
    }

    /// Promote a session from `starting_parents` into `sessions`, refusing to resurrect a session
    /// that `shutdown_all()` concurrently drained or marked as tearing down.
    async fn register_starting_session(
        &self,
        session: &Arc<ManagedDapSession>,
    ) -> Result<(), DapError> {
        self.register_session_inner(session, true).await
    }

    async fn register_session_inner(
        &self,
        session: &Arc<ManagedDapSession>,
        require_starting_entry: bool,
    ) -> Result<(), DapError> {
        {
            let mut sessions = self.state.sessions.lock().await;
            let mut starting = self.state.starting_parents.lock().await;
            if session.is_tearing_down() {
                return Err(DapError::TransportClosed(format!(
                    "DAP session `{}` was shut down during startup",
                    session.dap_session_id
                )));
            }
            if require_starting_entry {
                let removed = starting.remove(&session.dap_session_id);
                let matches_starting = removed
                    .as_ref()
                    .is_some_and(|entry| Arc::ptr_eq(entry, session));
                if !matches_starting {
                    if let Some(other) = removed {
                        starting.insert(other.dap_session_id.clone(), other);
                    }
                    return Err(DapError::TransportClosed(format!(
                        "DAP session `{}` was shut down during startup",
                        session.dap_session_id
                    )));
                }
            } else {
                starting.remove(&session.dap_session_id);
            }
            if sessions.contains_key(&session.dap_session_id) {
                return Err(session_exists(&session.dap_session_id));
            }
            sessions.insert(session.dap_session_id.clone(), Arc::clone(session));
        }

        // Only update `active_by_owner` while verifying (in `active_by_owner` -> `sessions` lock
        // order, matching `teardown_subtree`) that `session` was not concurrently torn down.
        let mut active = self.state.active_by_owner.lock().await;
        let still_live = {
            let sessions = self.state.sessions.lock().await;
            !session.is_tearing_down()
                && sessions
                    .get(&session.dap_session_id)
                    .is_some_and(|entry| Arc::ptr_eq(entry, session))
        };
        if still_live {
            active.insert(session.owner_oms_session, session.dap_session_id.clone());
        }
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

    /// Local TCP port backing `dap_session_id` when running over TCP transport.
    pub async fn adapter_tcp_port(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<Option<u16>, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        Ok(sess.client.tcp_port())
    }

    /// Read-only `sessions`: list all managed DAP sessions belonging to `caller`.
    pub async fn list_sessions(&self, caller: SessionId) -> Vec<DapSessionSummary> {
        let owned: Vec<Arc<ManagedDapSession>> = self
            .state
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

    /// Terminate debuggee (`terminate` if supported) and cleanly disconnect & kill adapter
    /// subprocess (synchronously tearing down any `startDebugging` child sessions).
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

    /// Disconnect from the DAP adapter, synchronously tear down all child sessions in its subtree,
    /// remove them from the active registry, and terminate & reap the adapter subprocess cleanly.
    ///
    /// The session is removed even if the adapter cannot be killed; the error is still returned.
    pub async fn disconnect(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        terminate_debuggee: bool,
    ) -> Result<DapSessionSummary, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let Some((summary, killed)) = self
            .state
            .teardown_subtree(&sess.dap_session_id, terminate_debuggee)
            .await
        else {
            return Err(DapError::SessionNotFound(sess.dap_session_id.clone()));
        };
        killed.map(|()| summary)
    }

    /// Shut down and terminate all managed DAP adapter subprocesses across all sessions. Programs
    /// that a session attached to go on.
    pub async fn shutdown_all(&self) {
        let drained: Vec<Arc<ManagedDapSession>> = {
            let mut guard = self.state.sessions.lock().await;
            let mut starting = self.state.starting_parents.lock().await;
            let mut all: Vec<Arc<ManagedDapSession>> = guard.values().cloned().collect();
            all.extend(starting.values().cloned());
            for session in &all {
                session.mark_tearing_down();
            }
            guard.clear();
            starting.clear();
            all
        };
        self.state.active_by_owner.lock().await.clear();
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
