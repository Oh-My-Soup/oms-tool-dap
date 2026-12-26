//! Reverse-request `startDebugging` child-session tree lifecycle, bounded depth/count enforcement
//! (`CS-37`), breakpoint tree synchronization, and synchronized parent-child teardown.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::{
    ManagedDapSession, SessionRegistryState,
    breakpoints::{
        serialize_data_breakpoints, serialize_function_breakpoints,
        serialize_instruction_breakpoints,
    },
};
use crate::{
    client::{ChildConnectEndpoint, DapClient, ReverseRequestFuture, StartDebuggingHandler},
    error::DapError,
    types::{
        DapBreakpointRecord, DapDataBreakpointRecord, DapFunctionBreakpointRecord,
        DapInstructionBreakpointRecord, DapSourceBreakpoint,
    },
};

/// RAII guard decrementing `root.pending_children` if child-session setup fails before insertion.
struct PendingChildGuard {
    root: Arc<ManagedDapSession>,
    armed: bool,
}

impl PendingChildGuard {
    fn new(root: Arc<ManagedDapSession>) -> Self {
        root.pending_children.fetch_add(1, Ordering::SeqCst);
        Self { root, armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
        self.root.pending_children.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for PendingChildGuard {
    fn drop(&mut self) {
        if self.armed {
            self.root.pending_children.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Cancellation-safe RAII rollback guard cleaning up an inserted child session (and closing its
/// socket/subtree) if `handle_start_debugging` is aborted mid-handshake (for example when the
/// parent connection hits EOF and aborts in-flight reverse-request tasks).
struct ChildHandshakeRollbackGuard {
    state: Arc<SessionRegistryState>,
    child_session_id: String,
    child_session: Arc<ManagedDapSession>,
    armed: bool,
}

impl ChildHandshakeRollbackGuard {
    fn new(
        state: Arc<SessionRegistryState>,
        child_session_id: String,
        child_session: Arc<ManagedDapSession>,
    ) -> Self {
        Self {
            state,
            child_session_id,
            child_session,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ChildHandshakeRollbackGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Mark tearing down synchronously so no concurrent nested `startDebugging` can attach
        // under this aborted child before asynchronous teardown finishes.
        self.child_session.mark_tearing_down();
        let state = Arc::clone(&self.state);
        let child_id = self.child_session_id.clone();
        let child_session = Arc::clone(&self.child_session);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if state.teardown_subtree(&child_id, false).await.is_none() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort socket cleanup after aborted child handshake"
                    )]
                    let _ = child_session.client.disconnect_and_kill(false).await;
                }
            });
        } else if let Ok(mut sessions) = self.state.sessions.try_lock() {
            sessions.remove(&self.child_session_id);
        }
    }
}

impl SessionRegistryState {
    /// Build a [`StartDebuggingHandler`] bound via `Weak<SessionRegistryState>` (preventing
    /// reference cycles) for `parent_session_id`.
    pub(super) fn make_start_debugging_handler(
        self: &Arc<Self>,
        parent_session_id: String,
    ) -> StartDebuggingHandler {
        let weak_state: Weak<Self> = Arc::downgrade(self);
        Arc::new(move |raw_args: Option<Value>| -> ReverseRequestFuture {
            let weak_state = weak_state.clone();
            let parent_id = parent_session_id.clone();
            Box::pin(async move {
                let Some(state) = weak_state.upgrade() else {
                    return Err(DapError::TransportClosed(
                        "DAP session manager has been shut down".to_owned(),
                    ));
                };
                state.handle_start_debugging(&parent_id, raw_args).await
            })
        })
    }

    async fn handle_start_debugging(
        self: &Arc<Self>,
        parent_session_id: &str,
        raw_args: Option<Value>,
    ) -> Result<Value, DapError> {
        let args = raw_args.ok_or_else(|| {
            DapError::InvalidArgument("startDebugging reverse request missing arguments".to_owned())
        })?;
        let request_kind = args.get("request").and_then(Value::as_str).ok_or_else(|| {
            DapError::InvalidArgument(
                "startDebugging requires `request` (`launch` or `attach`)".to_owned(),
            )
        })?;
        if request_kind != "launch" && request_kind != "attach" {
            return Err(DapError::InvalidArgument(format!(
                "startDebugging `request` must be `launch` or `attach`, got `{request_kind}`"
            )));
        }

        let mut config_obj = match args.get("configuration") {
            Some(Value::Object(map)) => map.clone(),
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(_) => {
                return Err(DapError::InvalidArgument(
                    "startDebugging `configuration` must be a JSON object".to_owned(),
                ));
            }
        };

        // Atomically validate parent liveness, bounds (depth & total tree count), and reserve a
        // child slot before opening any socket.
        let (parent, root, guard, child_session_id, child_depth, endpoint) = {
            let sessions = self.sessions.lock().await;
            let starting = self.starting_parents.lock().await;
            let parent = sessions
                .get(parent_session_id)
                .or_else(|| starting.get(parent_session_id))
                .cloned()
                .ok_or_else(|| DapError::SessionNotFound(parent_session_id.to_owned()))?;
            if parent.is_tearing_down() {
                return Err(DapError::TransportClosed(format!(
                    "parent DAP session `{parent_session_id}` is shutting down"
                )));
            }
            if let Some(principal) = parent.client.principal() {
                principal.check_active()?;
            }

            let max_depth = self.max_child_depth.load(Ordering::Relaxed);
            let child_depth = parent.depth.saturating_add(1);
            if child_depth > max_depth {
                return Err(DapError::InvalidArgument(format!(
                    "startDebugging child session depth ({child_depth}) exceeds maximum depth ({max_depth})"
                )));
            }

            let root = sessions
                .get(&parent.root_session_id)
                .or_else(|| starting.get(&parent.root_session_id))
                .cloned()
                .ok_or_else(|| DapError::SessionNotFound(parent.root_session_id.clone()))?;
            if root.is_tearing_down() {
                return Err(DapError::TransportClosed(format!(
                    "root DAP session `{}` is shutting down",
                    root.dap_session_id
                )));
            }

            let existing_descendants = sessions
                .values()
                .filter(|candidate| {
                    candidate.root_session_id == root.dap_session_id
                        && candidate.parent_session_id.is_some()
                })
                .count();
            let reserved = root.pending_children.load(Ordering::SeqCst);
            let max_children = self.max_children_per_tree.load(Ordering::Relaxed);
            if existing_descendants.saturating_add(reserved) >= max_children {
                return Err(DapError::InvalidArgument(format!(
                    "startDebugging child session count limit ({max_children}) exceeded for tree `{}`",
                    root.dap_session_id
                )));
            }

            let endpoint = parent.client.child_endpoint().cloned().ok_or_else(|| {
                DapError::InvalidArgument(format!(
                    "parent DAP session `{parent_session_id}` transport does not support startDebugging child connections"
                ))
            })?;

            let guard = PendingChildGuard::new(Arc::clone(&root));
            let child_session_id =
                self.allocate_child_session_id(&sessions, &starting, &parent.dap_session_id);
            (parent, root, guard, child_session_id, child_depth, endpoint)
        };

        // Enforce workspace path containment on child `cwd` and `program`!
        let child_cwd = match config_obj.get("cwd").and_then(Value::as_str) {
            Some(raw_cwd) => self.workspace.resolve_contained_path(raw_cwd)?,
            None => parent.cwd.clone(),
        };
        let child_program = match config_obj.get("program").and_then(Value::as_str) {
            Some(raw_program) => Some(self.workspace.resolve_contained_path(raw_program)?),
            None => None,
        };
        config_obj.insert(
            "cwd".to_owned(),
            Value::String(child_cwd.to_string_lossy().into_owned()),
        );
        if let Some(ref resolved_prog) = child_program {
            config_obj.insert(
                "program".to_owned(),
                Value::String(resolved_prog.to_string_lossy().into_owned()),
            );
        }

        let child_client = self.connect_child_client(&parent, &endpoint).await?;
        child_client.set_start_debugging_handler(
            self.make_start_debugging_handler(child_session_id.clone()),
        );

        let child_session = Arc::new(ManagedDapSession {
            dap_session_id: child_session_id.clone(),
            owner_oms_session: parent.owner_oms_session,
            adapter_name: parent.adapter_name.clone(),
            cwd: child_cwd,
            program: child_program,
            client: child_client,
            parent_session_id: Some(parent.dap_session_id.clone()),
            root_session_id: root.dap_session_id.clone(),
            depth: child_depth,
            child_session_ids: Mutex::new(Vec::new()),
            pending_children: AtomicUsize::new(0),
            tearing_down: AtomicBool::new(false),
            source_breakpoints: Mutex::new(BTreeMap::new()),
            function_breakpoints: Mutex::new(Vec::new()),
            instruction_breakpoints: Mutex::new(Vec::new()),
            data_breakpoints: Mutex::new(Vec::new()),
            tree_breakpoint_change: Arc::clone(&root.tree_breakpoint_change),
            ready_for_breakpoints: AtomicBool::new(false),
        });

        // Register the child under the parent before the child handshake so any nested
        // `startDebugging` from the child resolves cleanly against the tree.
        let rollback = {
            let mut sessions = self.sessions.lock().await;
            let starting = self.starting_parents.lock().await;
            let parent_present = sessions.contains_key(&parent.dap_session_id)
                || starting.contains_key(&parent.dap_session_id);
            if parent.is_tearing_down()
                || root.is_tearing_down()
                || !parent_present
                || !parent.client.is_open()
            {
                drop(starting);
                drop(sessions);
                drop(guard);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup because parent began tearing down concurrently"
                )]
                let _ = child_session.client.disconnect_and_kill(false).await;
                return Err(DapError::TransportClosed(format!(
                    "parent DAP session `{parent_session_id}` closed while starting child session"
                )));
            }
            sessions.insert(child_session_id.clone(), Arc::clone(&child_session));
            parent
                .child_session_ids
                .lock()
                .await
                .push(child_session_id.clone());
            guard.disarm();
            ChildHandshakeRollbackGuard::new(
                Arc::clone(self),
                child_session_id.clone(),
                Arc::clone(&child_session),
            )
        };

        let handshake = self
            .start_child_debuggee(
                &root,
                &child_session,
                request_kind,
                Value::Object(config_obj),
            )
            .await;
        rollback.disarm();
        if let Err(error) = handshake {
            drop(self.teardown_subtree(&child_session_id, false).await);
            return Err(error);
        }

        Ok(json!({}))
    }

    fn allocate_child_session_id(
        &self,
        sessions: &BTreeMap<String, Arc<ManagedDapSession>>,
        starting: &BTreeMap<String, Arc<ManagedDapSession>>,
        parent_id: &str,
    ) -> String {
        loop {
            let num = self.next_session_num.fetch_add(1, Ordering::Relaxed);
            let candidate = format!("{parent_id}-child-{num}");
            if !sessions.contains_key(&candidate) && !starting.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    async fn connect_child_client(
        &self,
        parent: &ManagedDapSession,
        endpoint: &ChildConnectEndpoint,
    ) -> Result<Arc<DapClient>, DapError> {
        let principal = parent.client.principal();
        let config = parent.client.client_config().clone();
        let unconfined = parent.client.is_unconfined();
        let client = match endpoint {
            ChildConnectEndpoint::Tcp {
                host,
                port,
                allow_non_loopback,
            } => {
                DapClient::connect_tcp_internal(
                    parent.adapter_name.clone(),
                    host,
                    *port,
                    *allow_non_loopback,
                    principal,
                    config,
                    unconfined,
                )
                .await?
            }
            #[cfg(unix)]
            ChildConnectEndpoint::UnixSocket(path) => {
                DapClient::connect_unix_socket_internal(
                    parent.adapter_name.clone(),
                    path,
                    principal,
                    config,
                    unconfined,
                )
                .await?
            }
        };
        Ok(Arc::new(client))
    }

    async fn start_child_debuggee(
        &self,
        root: &ManagedDapSession,
        child: &ManagedDapSession,
        request_kind: &str,
        arguments: Value,
    ) -> Result<(), DapError> {
        let capabilities = self.initialize_adapter(&child.client).await?;
        let started = child
            .client
            .begin_request(request_kind, Some(arguments), None)
            .await?;
        let configure = async {
            child
                .client
                .wait_for_initialized(self.client_config.request_timeout)
                .await?;
            self.apply_root_breakpoints_to_child(root, child).await;
            if capabilities.supports_configuration_done_request {
                child
                    .client
                    .send_request("configurationDone", Some(json!({})), None)
                    .await?;
            }
            Ok(())
        };
        tokio::try_join!(biased; started.wait(), configure)?;

        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort capture of immediate stop on entry for child session"
        )]
        let _ = child
            .client
            .wait_for_stop_or_terminate(0, Duration::from_millis(50))
            .await;
        child
            .client
            .update_runtime(|runtime| {
                if matches!(
                    runtime.status,
                    crate::types::DapSessionStatus::Launching
                        | crate::types::DapSessionStatus::Configuring
                ) {
                    runtime.status = crate::types::DapSessionStatus::Running;
                }
            })
            .await;
        Ok(())
    }

    /// Best-effort replay of the root session's breakpoints into a newly initialized child session.
    ///
    /// Acquires `root.tree_breakpoint_change` so initial replay and subsequent peer propagations
    /// are strictly serialized without races or deadlocks.
    pub(super) async fn apply_root_breakpoints_to_child(
        &self,
        root: &ManagedDapSession,
        child: &ManagedDapSession,
    ) {
        let _tree_lock = root.tree_breakpoint_change.lock().await;
        let source_snapshot: Vec<(PathBuf, Vec<DapBreakpointRecord>)> = root
            .source_breakpoints
            .lock()
            .await
            .iter()
            .map(|(path, entries)| (path.clone(), entries.clone()))
            .collect();
        for (file, entries) in source_snapshot {
            let specs: Vec<DapSourceBreakpoint> = entries
                .iter()
                .map(|entry| DapSourceBreakpoint {
                    line: entry.line,
                    condition: entry.condition.clone(),
                    hit_condition: entry.hit_condition.clone(),
                })
                .collect();
            let file_name = file
                .file_name()
                .map_or_default(|name| name.to_string_lossy().into_owned());
            if let Ok(body) = child
                .client
                .send_request(
                    "setBreakpoints",
                    Some(json!({
                        "source": { "name": file_name, "path": file.to_string_lossy() },
                        "breakpoints": specs,
                    })),
                    None,
                )
                .await
            {
                let records = map_source_bp_records(specs, &body);
                child.source_breakpoints.lock().await.insert(file, records);
            }
        }

        let caps = child.client.capabilities().await;
        if caps.supports_function_breakpoints {
            let fn_bps: Vec<DapFunctionBreakpointRecord> =
                root.function_breakpoints.lock().await.clone();
            if !fn_bps.is_empty() {
                let args = serialize_function_breakpoints(&fn_bps);
                if let Ok(body) = child
                    .client
                    .send_request("setFunctionBreakpoints", Some(args), None)
                    .await
                {
                    *child.function_breakpoints.lock().await =
                        map_function_bp_records(fn_bps, &body);
                }
            }
        }

        if caps.supports_instruction_breakpoints {
            let ibps: Vec<DapInstructionBreakpointRecord> =
                root.instruction_breakpoints.lock().await.clone();
            if !ibps.is_empty() {
                let args = serialize_instruction_breakpoints(&ibps);
                if let Ok(body) = child
                    .client
                    .send_request("setInstructionBreakpoints", Some(args), None)
                    .await
                {
                    *child.instruction_breakpoints.lock().await =
                        map_instruction_bp_records(ibps, &body);
                }
            }
        }

        if caps.supports_data_breakpoints {
            let dbps: Vec<DapDataBreakpointRecord> = root.data_breakpoints.lock().await.clone();
            if !dbps.is_empty() {
                let args = serialize_data_breakpoints(&dbps);
                if let Ok(body) = child
                    .client
                    .send_request("setDataBreakpoints", Some(args), None)
                    .await
                {
                    *child.data_breakpoints.lock().await = map_data_bp_records(dbps, &body);
                }
            }
        }
        child.ready_for_breakpoints.store(true, Ordering::SeqCst);
    }

    /// Return all other live, initialized sessions in the same tree as `origin`.
    pub(super) async fn live_tree_peers(
        &self,
        origin: &ManagedDapSession,
    ) -> Vec<Arc<ManagedDapSession>> {
        let sessions = self.sessions.lock().await;
        sessions
            .values()
            .filter(|candidate| {
                candidate.root_session_id == origin.root_session_id
                    && candidate.dap_session_id != origin.dap_session_id
                    && candidate.ready_for_breakpoints.load(Ordering::SeqCst)
                    && !candidate.is_tearing_down()
                    && candidate.client.is_open()
            })
            .cloned()
            .collect()
    }

    /// Synchronized post-order teardown of `session_id` and all of its descendant child sessions.
    ///
    /// Removes every session in the subtree from the registry even if a kill fails, and returns
    /// `(root_session_summary, first_kill_error)`.
    pub(super) async fn teardown_subtree(
        &self,
        session_id: &str,
        terminate_debuggee: bool,
    ) -> Option<(crate::types::DapSessionSummary, Result<(), DapError>)> {
        // Atomically mark and detach the entire subtree so no concurrent `startDebugging` can
        // attach new children while tearing down.
        let (target_session, post_order) = {
            let mut sessions = self.sessions.lock().await;
            let starting = self.starting_parents.lock().await;
            let root_target = sessions.get(session_id).cloned()?;
            let mut visited = BTreeSet::new();
            let mut stack: Vec<(Arc<ManagedDapSession>, bool)> =
                vec![(Arc::clone(&root_target), false)];
            let mut order: Vec<Arc<ManagedDapSession>> = Vec::new();

            while let Some((node, expanded)) = stack.pop() {
                if expanded {
                    order.push(node);
                    continue;
                }
                if !visited.insert(node.dap_session_id.clone()) {
                    continue;
                }
                node.mark_tearing_down();
                let child_ids = node.child_session_ids.lock().await.clone();
                stack.push((Arc::clone(&node), true));
                for child_id in child_ids {
                    if let Some(child) = sessions.get(&child_id).cloned() {
                        stack.push((child, false));
                    }
                }
            }

            // Detach `root_target` from its parent's `child_session_ids` if it is a child session,
            // checking both active `sessions` and in-flight `starting_parents` so a failed
            // handshake during parent launch never leaves a dangling child ID on the parent.
            if let Some(ref parent_id) = root_target.parent_session_id {
                if let Some(parent) = sessions
                    .get(parent_id)
                    .or_else(|| starting.get(parent_id))
                    .cloned()
                {
                    parent
                        .child_session_ids
                        .lock()
                        .await
                        .retain(|existing| existing != &root_target.dap_session_id);
                }
            }

            // Remove all subtree sessions from the registry now.
            for node in &order {
                sessions.remove(&node.dap_session_id);
                node.child_session_ids.lock().await.clear();
            }

            (root_target, order)
        };

        // Disconnect children first (post-order), then the target session itself.
        let mut first_error: Option<DapError> = None;
        for node in &post_order {
            let terminate_this = if node.dap_session_id == target_session.dap_session_id {
                terminate_debuggee
            } else {
                node.launched_program() || terminate_debuggee
            };
            if let Err(error) = node.client.disconnect_and_kill(terminate_this).await {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }

        // Repair `active_by_owner` if it pointed to any removed session in the subtree.
        let removed_ids: BTreeSet<&str> = post_order
            .iter()
            .map(|node| node.dap_session_id.as_str())
            .collect();
        let owner = target_session.owner_oms_session;
        {
            let mut active_guard = self.active_by_owner.lock().await;
            let active_was_removed = active_guard
                .get(&owner)
                .is_some_and(|active_id| removed_ids.contains(active_id.as_str()));
            if active_was_removed {
                active_guard.remove(&owner);
                let next_active = self
                    .sessions
                    .lock()
                    .await
                    .values()
                    .find(|session| session.owner_oms_session == owner)
                    .map(|session| session.dap_session_id.clone());
                if let Some(next_id) = next_active {
                    active_guard.insert(owner, next_id);
                }
            }
        }

        let summary = target_session.summary().await;
        let result = match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        };
        Some((summary, result))
    }
}

pub(super) fn map_source_bp_records(
    specs: Vec<DapSourceBreakpoint>,
    body: &Value,
) -> Vec<DapBreakpointRecord> {
    let raw_bps = body
        .get("breakpoints")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut records = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.into_iter().enumerate() {
        let resp_bp = raw_bps.get(idx);
        records.push(DapBreakpointRecord {
            id: resp_bp.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
            verified: resp_bp
                .and_then(|bp| bp.get("verified"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            line: resp_bp
                .and_then(|bp| bp.get("line"))
                .and_then(Value::as_u64)
                .and_then(|raw_line| u32::try_from(raw_line).ok())
                .unwrap_or(spec.line),
            condition: spec.condition,
            hit_condition: spec.hit_condition,
            message: resp_bp
                .and_then(|bp| bp.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    records
}

pub(super) fn map_function_bp_records(
    desired: Vec<DapFunctionBreakpointRecord>,
    body: &Value,
) -> Vec<DapFunctionBreakpointRecord> {
    let raw_bps = body
        .get("breakpoints")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut updated = Vec::with_capacity(desired.len());
    for (idx, item) in desired.into_iter().enumerate() {
        let response = raw_bps.get(idx);
        updated.push(DapFunctionBreakpointRecord {
            id: response.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
            verified: response
                .and_then(|bp| bp.get("verified"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            message: response
                .and_then(|bp| bp.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            ..item
        });
    }
    updated
}

pub(super) fn map_instruction_bp_records(
    desired: Vec<DapInstructionBreakpointRecord>,
    body: &Value,
) -> Vec<DapInstructionBreakpointRecord> {
    let raw_bps = body
        .get("breakpoints")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut updated = Vec::with_capacity(desired.len());
    for (idx, item) in desired.into_iter().enumerate() {
        let response = raw_bps.get(idx);
        updated.push(DapInstructionBreakpointRecord {
            id: response.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
            verified: response
                .and_then(|bp| bp.get("verified"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            message: response
                .and_then(|bp| bp.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            ..item
        });
    }
    updated
}

pub(super) fn map_data_bp_records(
    desired: Vec<DapDataBreakpointRecord>,
    body: &Value,
) -> Vec<DapDataBreakpointRecord> {
    let raw_bps = body
        .get("breakpoints")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut updated = Vec::with_capacity(desired.len());
    for (idx, item) in desired.into_iter().enumerate() {
        let response = raw_bps.get(idx);
        updated.push(DapDataBreakpointRecord {
            id: response.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
            verified: response
                .and_then(|bp| bp.get("verified"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            message: response
                .and_then(|bp| bp.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            ..item
        });
    }
    updated
}
