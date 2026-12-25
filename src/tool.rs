//! Slot 3 `DapTool` (`oms_sdk::Tool`) exposing the Debug Adapter Protocol session manager
//! with pre-execution action classification (`DEBUG_READONLY_ACTIONS` vs `Exec` / `Critical`),
//! `oms-kernel` capability admission, fail-closed workspace path containment, and structured
//! output rendering (faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/debug.ts`).

mod actions;
mod config;
mod input;
mod render;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    process::ExitStatus,
    sync::Arc,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ConflictFootprint, FsConstraints,
    HOST_FILESYSTEM_HANDLE, MountMode, NetworkProtocol, RedirectPolicy, RelativeResourcePath,
    ResourceHandleId, SchedulingClass, SessionId, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_kernel::{CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde_json::Value;
use tokio::sync::Mutex;

pub use self::config::{DapToolConfig, DebugAdapter};
use self::{
    actions::AuthorizedAdapterLaunch,
    input::{DapToolInput, debug_tool_input_schema},
};
use crate::{
    client::DapClientConfig,
    error::DapError,
    policy::{
        DAP_ADAPTER_PROGRAM_HANDLE, DEBUG_CONTROL_HANDLE, DapAdapterPrincipal, DapWorkspaceRoot,
        DebugAction, DebugActionClassification, WORKSPACE_ROOT_HANDLE,
        authorize_confined_socket_from_specs, authorize_confined_socket_with_kernel,
        authorize_debug_action_from_specs, authorize_debug_action_with_kernel,
        authorize_network_connect_origins_from_specs, authorize_unconfined_action_with_kernel,
        authorizes_program_handle_for_action, confined_socket_kernel_capability_set,
        unconfined_kernel_capability_set,
    },
    session::{DapExecutionMode, DapSessionManager},
    types::DapTransport,
};

/// Canonical tool identifier advertised by [`DapTool`].
pub const DAP_TOOL_ID: &str = "debug";

/// Capability isolation profile for an adapter principal within one OMS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrincipalProfile {
    ConfinedStdio,
    ConfinedTcp,
    Unconfined,
}

impl PrincipalProfile {
    const fn for_launch(
        execution_mode: DapExecutionMode,
        transport: &DapTransport,
    ) -> Option<Self> {
        match execution_mode {
            DapExecutionMode::CleanEnvProcess => Some(Self::Unconfined),
            DapExecutionMode::OsConfined => match transport {
                DapTransport::Stdio => Some(Self::ConfinedStdio),
                DapTransport::Tcp { .. } => Some(Self::ConfinedTcp),
                DapTransport::UnixSocket { .. } => None,
            },
        }
    }
}

/// Principals of one OMS session, kept separate by confinement and transport profile so stdio
/// confined adapters never inherit socket rights, confined adapters never inherit unconfined
/// capabilities, and revocation kills every adapter started for the session.
#[derive(Default)]
struct SessionPrincipals {
    confined_stdio: Option<Arc<DapAdapterPrincipal>>,
    confined_tcp: Option<Arc<DapAdapterPrincipal>>,
    unconfined: Option<Arc<DapAdapterPrincipal>>,
}

impl SessionPrincipals {
    fn slot(&self, profile: PrincipalProfile) -> Option<&Arc<DapAdapterPrincipal>> {
        match profile {
            PrincipalProfile::ConfinedStdio => self.confined_stdio.as_ref(),
            PrincipalProfile::ConfinedTcp => self.confined_tcp.as_ref(),
            PrincipalProfile::Unconfined => self.unconfined.as_ref(),
        }
    }

    fn slot_mut(&mut self, profile: PrincipalProfile) -> &mut Option<Arc<DapAdapterPrincipal>> {
        match profile {
            PrincipalProfile::ConfinedStdio => &mut self.confined_stdio,
            PrincipalProfile::ConfinedTcp => &mut self.confined_tcp,
            PrincipalProfile::Unconfined => &mut self.unconfined,
        }
    }

    fn all(&self) -> impl Iterator<Item = &Arc<DapAdapterPrincipal>> {
        self.confined_stdio
            .iter()
            .chain(self.confined_tcp.iter())
            .chain(self.unconfined.iter())
    }
}

/// The authority that debug adapters run under, by OMS session.
#[derive(Default)]
struct AdapterAuthority {
    /// Principals of a session, partitioned by execution mode, so one revocation reaches every
    /// adapter while confined and unconfined principals remain capability-isolated.
    principals: BTreeMap<SessionId, SessionPrincipals>,
    /// Sessions whose authority was revoked. They never get an adapter again.
    revoked: BTreeSet<SessionId>,
}

/// Slot 3 DAP debug tool (`oms_sdk::Tool`).
pub struct DapTool {
    config: Arc<DapToolConfig>,
    /// `None` if the configured directory is not a valid root.
    root: Option<DapWorkspaceRoot>,
    manager: Mutex<Option<Arc<DapSessionManager>>>,
    authority: Mutex<AdapterAuthority>,
}

impl DapTool {
    /// Construct a new [`DapTool`] (lazily initializing [`DapSessionManager`] on first `execute`
    /// so zero-FS confined handshakes require zero startup disk access).
    pub fn new(config: DapToolConfig) -> Self {
        Self::with_manager(config, None)
    }

    fn with_manager(config: DapToolConfig, manager: Option<Arc<DapSessionManager>>) -> Self {
        Self {
            root: DapWorkspaceRoot::new(&config.workspace_dir).ok(),
            config: Arc::new(config),
            manager: Mutex::new(manager),
            authority: Mutex::default(),
        }
    }

    /// Construct a [`DapTool`] sharing a pre-existing [`DapSessionManager`].
    pub fn with_session_manager(config: DapToolConfig, manager: Arc<DapSessionManager>) -> Self {
        Self::with_manager(config, Some(manager))
    }

    /// Whether a call can reach an adapter without a sandbox. If the session is not known yet, every
    /// configured adapter counts.
    fn may_reach_unconfined_adapter(&self, dap_session_id: Option<&str>) -> bool {
        let by_session = self
            .manager
            .try_lock()
            .ok()
            .and_then(|manager| manager.as_ref()?.may_reach_unconfined(dap_session_id));
        by_session.unwrap_or_else(|| {
            let is_unconfined = |mode| mode == DapExecutionMode::CleanEnvProcess;
            (self.config.adapter_program.is_some() && is_unconfined(self.config.execution_mode))
                || self
                    .config
                    .adapters
                    .iter()
                    .any(|adapter| is_unconfined(adapter.execution_mode))
        })
    }

    fn relative_path(&self, raw: &str) -> Result<RelativeResourcePath, DapError> {
        self.root
            .as_ref()
            .ok_or_else(|| {
                DapError::InvalidArgument("the workspace directory is not valid".to_owned())
            })?
            .relative_without_io(raw)
    }

    pub fn config(&self) -> &DapToolConfig {
        &self.config
    }

    /// Shut down and terminate all active DAP sessions managed by this tool.
    pub async fn shutdown_all(&self) {
        if let Some(mgr) = self.manager.lock().await.clone() {
            mgr.shutdown_all().await;
        }
    }

    /// Revoke the authority of `session_id`: kill every debug adapter this tool started for it,
    /// confined or not, and refuse every later call of the session.
    ///
    /// Returns the exit status of each adapter that was killed.
    ///
    /// # Errors
    ///
    /// If a kill failed. The session stays revoked, and calling this again retries the kill.
    pub async fn revoke_session(&self, session_id: SessionId) -> Result<Vec<ExitStatus>, DapError> {
        let principals: Vec<Arc<DapAdapterPrincipal>> = {
            let mut authority = self.authority.lock().await;
            authority.revoked.insert(session_id);
            authority
                .principals
                .get(&session_id)
                .map_or_default(|entry| entry.all().cloned().collect())
        };
        let mut statuses = Vec::new();
        let mut first_error = None;
        for principal in principals {
            match principal.revoke_parent().await {
                Ok(killed) => statuses.extend(killed),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(statuses),
        }
    }

    async fn get_or_init_manager(&self) -> Result<Arc<DapSessionManager>, DapError> {
        let mut guard = self.manager.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }

        let mut client_cfg = DapClientConfig::for_workspace(&self.config.workspace_dir);
        client_cfg.request_timeout = self.config.request_timeout;
        client_cfg.max_frame_bytes = self.config.max_frame_bytes;
        client_cfg.max_output_bytes = self.config.max_output_bytes;

        let mgr = Arc::new(
            DapSessionManager::new(
                &self.config.workspace_dir,
                client_cfg,
                self.config.execution_mode,
            )?
            .with_child_session_limits(
                self.config.max_child_session_depth,
                self.config.max_child_sessions_per_tree,
            ),
        );
        *guard = Some(Arc::clone(&mgr));
        Ok(mgr)
    }

    /// Check revocation and base capability requirements for `invocation` without mutating
    /// session principal state.
    async fn authorize_base_action(
        &self,
        invocation: &ToolInvocation,
        classification: &DebugActionClassification,
    ) -> Result<(), DapError> {
        if self
            .authority
            .lock()
            .await
            .revoked
            .contains(&invocation.session_id)
        {
            return Err(DapError::Revoked {
                adapter_id: self.config.default_adapter_name.clone(),
                session_id: invocation.session_id,
            });
        }

        if let Some(ref layers) = self.config.authority_layers {
            authorize_debug_action_with_kernel(
                classification,
                layers,
                self.config.workspace_scope,
            )?;
        }

        if self.config.require_invocation_grants || !invocation.granted_capabilities.is_empty() {
            authorize_debug_action_from_specs(
                classification,
                &invocation.granted_capabilities,
                self.config.workspace_scope,
            )?;
        }

        Ok(())
    }

    /// Enforce kernel-layer and invocation-grant full-access requirements before starting or
    /// running code in an unconfined (`CleanEnvProcess`) adapter.
    fn authorize_unconfined_action(
        &self,
        invocation: &ToolInvocation,
        action: DebugAction,
    ) -> Result<(), DapError> {
        if let Some(ref layers) = self.config.authority_layers {
            authorize_unconfined_action_with_kernel(action, layers, self.config.workspace_scope)?;
        }
        check_full_access_granted(action, &invocation.granted_capabilities)
    }

    /// Enforce kernel-layer and invocation-grant requirements for OS-confined socket adapters
    /// (TCP requires `network_connect`; confined Unix domain sockets fail closed).
    fn authorize_confined_transport(
        &self,
        invocation: &ToolInvocation,
        action: DebugAction,
        transport: &DapTransport,
    ) -> Result<(), DapError> {
        if matches!(transport, DapTransport::UnixSocket { .. }) {
            return Err(DapError::CapabilityDenied {
                action: action.as_str().to_owned(),
                reason: "Unix domain socket DAP transport cannot run under OsConfined mode because OS confinement disallows creating Unix socket files; configure CleanEnvProcess explicitly or use Stdio/Tcp transport".to_owned(),
            });
        }
        let needs_network = matches!(transport, DapTransport::Tcp { .. });
        if !needs_network {
            return Ok(());
        }
        if let Some(ref layers) = self.config.authority_layers {
            authorize_confined_socket_with_kernel(
                action,
                needs_network,
                false,
                layers,
                self.config.workspace_scope,
            )?;
        }
        if self.config.require_invocation_grants || !invocation.granted_capabilities.is_empty() {
            authorize_confined_socket_from_specs(
                action,
                needs_network,
                false,
                &invocation.granted_capabilities,
            )?;
        }
        Ok(())
    }

    /// Return the session's principal for `(execution_mode, transport)`, attenuating a new one if
    /// needed.
    ///
    /// Called only after all action, adapter, transport, path, and unconfined-access authorization
    /// checks succeed.
    async fn adapter_principal_for_session(
        &self,
        session_id: SessionId,
        classification: &DebugActionClassification,
        execution_mode: DapExecutionMode,
        transport: &DapTransport,
    ) -> Result<Arc<DapAdapterPrincipal>, DapError> {
        let Some(profile) = PrincipalProfile::for_launch(execution_mode, transport) else {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "Unix domain socket DAP transport cannot run under OsConfined mode because OS confinement disallows creating Unix socket files; configure CleanEnvProcess explicitly or use Stdio/Tcp transport".to_owned(),
            });
        };
        let mut authority = self.authority.lock().await;
        if authority.revoked.contains(&session_id) {
            return Err(DapError::Revoked {
                adapter_id: self.config.default_adapter_name.clone(),
                session_id,
            });
        }
        if let Some(principal) = authority
            .principals
            .get(&session_id)
            .and_then(|entry| entry.slot(profile))
        {
            return Ok(Arc::clone(principal));
        }

        let requested_adapter_caps = match profile {
            PrincipalProfile::ConfinedStdio => {
                classification.required_kernel_capability_set(self.config.workspace_scope)
            }
            PrincipalProfile::ConfinedTcp => {
                confined_socket_kernel_capability_set(self.config.workspace_scope, true, false)
            }
            PrincipalProfile::Unconfined => {
                unconfined_kernel_capability_set(self.config.workspace_scope)
            }
        };
        let parent_caps = self.config.parent_capabilities.unwrap_or_else(|| {
            let mut parent_flags = requested_adapter_caps.flags;
            parent_flags.delegate = true;
            CapabilitySet {
                flags: parent_flags,
                resource_scope: self.config.workspace_scope,
                secret_scope: ResourceScope::Empty,
            }
        });
        let domain_name = match profile {
            PrincipalProfile::ConfinedStdio => format!("oms-tool-dap-s{}", session_id.as_u64()),
            PrincipalProfile::ConfinedTcp => format!("oms-tool-dap-tcp-s{}", session_id.as_u64()),
            PrincipalProfile::Unconfined => {
                format!("oms-tool-dap-unconfined-s{}", session_id.as_u64())
            }
        };
        let auth_domain = AuthorizationDomain::new(domain_name)
            .map_err(|error| DapError::InvalidArgument(error.to_string()))?;
        let principal = Arc::new(DapAdapterPrincipal::attenuate(
            &self.config.default_adapter_name,
            session_id,
            auth_domain,
            parent_caps,
            requested_adapter_caps,
        )?);
        *authority
            .principals
            .entry(session_id)
            .or_default()
            .slot_mut(profile) = Some(Arc::clone(&principal));
        Ok(principal)
    }
}

impl DapToolConfig {
    /// The adapter that a `launch` or `attach` names, or else the one for the language/root
    /// markers of its program, or else one for all languages.
    fn select_adapter(&self, input: &DapToolInput) -> Result<DebugAdapter, DapError> {
        let adapters = &self.adapters;
        let chosen = match input.adapter.as_deref() {
            Some(name) => adapters
                .iter()
                .find(|adapter| adapter.name.eq_ignore_ascii_case(name))
                .or_else(|| {
                    let canonical = self.adapter_registry.get(name)?;
                    adapters
                        .iter()
                        .find(|adapter| canonical.matches_name(&adapter.name))
                }),
            None => match input.program.as_deref() {
                Some(raw_program) => {
                    // Fail closed via `DapWorkspaceRoot` BEFORE invoking registry auto-discovery
                    // so raw `..` or escaping paths can never probe outside `workspace_dir`.
                    let workspace = DapWorkspaceRoot::new(&self.workspace_dir)?;
                    let resolved_program = workspace.resolve_contained_path(raw_program)?;
                    let resolved_text = resolved_program.to_string_lossy();
                    adapters
                        .iter()
                        .find(|adapter| adapter.handles(&resolved_text))
                        .or_else(|| {
                            self.adapter_registry
                                .discover(&self.workspace_dir, Some(&resolved_program), None)
                                .into_iter()
                                .find_map(|discovered| {
                                    adapters.iter().find(|adapter| {
                                        discovered.adapter.matches_name(&adapter.name)
                                    })
                                })
                        })
                        .or_else(|| adapters.iter().find(|adapter| adapter.languages.is_empty()))
                }
                None => adapters.iter().find(|adapter| adapter.languages.is_empty()),
            },
        };
        if let Some(adapter) = chosen {
            return Ok(adapter.clone());
        }
        if let Some(program) = &self.adapter_program {
            return Ok(DebugAdapter {
                name: input
                    .adapter
                    .clone()
                    .unwrap_or_else(|| self.default_adapter_name.clone()),
                program: program.clone(),
                args: self.adapter_args.clone(),
                languages: Vec::new(),
                execution_mode: self.execution_mode,
                env: None,
            });
        }
        match (adapters.as_slice(), &input.adapter) {
            ([], _) => Err(DapError::InvalidArgument(
                "no DAP adapter binary configured (`--adapter-bin`)".to_owned(),
            )),
            ([only], None) => Ok(only.clone()),
            (_, Some(name)) => Err(DapError::InvalidArgument(format!(
                "there is no debug adapter `{name}`, only {}",
                self.adapter_names()
            ))),
            (_, None) => Err(DapError::InvalidArgument(format!(
                "several debug adapters are configured: pass `adapter` ({})",
                self.adapter_names()
            ))),
        }
    }

    /// The adapter for a `launch` or `attach`. A sandboxed one is refused on Windows before the user
    /// is asked, because the sandbox there cannot give a program access to the workspace. A
    /// `connect_only` socket transport is also refused in `OsConfined` mode because an external
    /// server cannot be placed inside an OS sandbox.
    fn adapter_to_start(&self, input: &DapToolInput) -> Result<DebugAdapter, DapError> {
        let adapter = self.select_adapter(input)?;
        if cfg!(windows) && adapter.execution_mode == DapExecutionMode::OsConfined {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "Windows cannot run a debug adapter in a sandbox. Only the user can start this one without it, with `confined = false` for the adapter in the user config.toml, or with `--unconfined` for the standalone program".to_owned(),
            });
        }
        let transport = self.transport_for_adapter(&adapter.name);
        if adapter.execution_mode == DapExecutionMode::OsConfined && transport.is_connect_only() {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "connect_only socket transport connects to an external unsandboxed DAP server and cannot run under OsConfined mode; configure CleanEnvProcess explicitly".to_owned(),
            });
        }
        if adapter.execution_mode == DapExecutionMode::OsConfined
            && matches!(transport, DapTransport::UnixSocket { .. })
        {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "Unix domain socket DAP transport cannot run under OsConfined mode because OS confinement disallows creating Unix socket files; configure CleanEnvProcess explicitly or use Stdio/Tcp transport".to_owned(),
            });
        }
        Ok(adapter)
    }

    fn adapter_names(&self) -> String {
        self.adapters
            .iter()
            .map(|adapter| adapter.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What code in an adapter without a sandbox can do.
fn full_access_capabilities() -> [CapabilitySpec; 2] {
    [
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                static_handle(DAP_ADAPTER_PROGRAM_HANDLE),
                static_handle(DEBUG_CONTROL_HANDLE),
            ],
            allow_network: true,
        },
        CapabilitySpec::FsWrite {
            root_handle: static_handle(HOST_FILESYSTEM_HANDLE),
            subpath: None,
            max_write_bytes: None,
        },
    ]
}

/// Refuse to start or run code in an adapter without a sandbox unless the invocation explicitly
/// carries both unrestricted `FsWrite` on `host-filesystem` and network-enabled `ProcessSpawn`
/// authorizing the required debug handle (`dap-adapter` for `launch`/`attach`, or
/// `debug-control`/`dap-adapter` for running code on an existing session).
///
/// Always fails closed on an empty grant list so capability-unaware callers cannot bypass
/// `NO SANDBOX` authorization.
fn check_full_access_granted(
    action: DebugAction,
    granted: &[CapabilitySpec],
) -> Result<(), DapError> {
    let has_host_fs = granted.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::FsWrite {
                root_handle,
                subpath,
                max_write_bytes: None,
            } if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
                && subpath.as_ref().is_none_or(RelativeResourcePath::is_root)
        )
    });
    let has_network_spawn = granted.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                allow_network: true,
            } if authorizes_program_handle_for_action(action, allowed_program_handles)
        )
    });
    if has_host_fs && has_network_spawn {
        return Ok(());
    }
    Err(DapError::CapabilityDenied {
        action: action.as_str().to_owned(),
        reason: "the adapter of this debug session is not sandboxed, and the call was approved without that notice. Repeat the call to ask again".to_owned(),
    })
}

#[expect(
    clippy::expect_used,
    reason = "the resource handle ids are non-empty compile-time constants"
)]
fn static_handle(id: &str) -> ResourceHandleId {
    ResourceHandleId::new(id).expect("static handle valid")
}

fn format_tcp_origin(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("tcp://[{host}]:{port}")
    } else {
        format!("tcp://{host}:{port}")
    }
}

/// Canonical TCP `NetworkConnect` origins required by a `launch`/`attach` invocation, shared by
/// both [`Tool::invocation_capabilities`] and [`Tool::execute`] so declared origins are always
/// enforced fail-closed.
fn required_tcp_origins(
    action: DebugAction,
    input: &DapToolInput,
    transport: Option<&DapTransport>,
) -> Vec<String> {
    let mut origins = Vec::new();
    if let Some(DapTransport::Tcp {
        host,
        port: Some(port),
        ..
    }) = transport
    {
        origins.push(format_tcp_origin(host, *port));
    }
    if let (DebugAction::Attach, Some(port)) = (action, input.port) {
        let host = input.host.as_deref().unwrap_or("127.0.0.1");
        let attach_origin = format_tcp_origin(host, port);
        if !origins
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&attach_origin))
        {
            origins.push(attach_origin);
        }
    }
    origins
}

#[async_trait]
impl Tool for DapTool {
    fn descriptor(&self) -> ToolDescriptor {
        let root_handle = static_handle(WORKSPACE_ROOT_HANDLE);

        let mut description = "Debug workspace programs over the Debug Adapter Protocol (DAP). Read-only inspection actions (`sessions`, `threads`, `stack_trace`, `scopes`, `variables`, `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`, `evaluate(watch)`) run under `SchedulingClass::Read` / `ApprovalSeverity::Low`, while execution and mutating actions (`launch`, `attach` [Critical], `set_breakpoint`, `remove_breakpoint`, `set_instruction_breakpoint`, `continue`, `step_*`, `pause`, `evaluate(repl)`, `disconnect`, `terminate`) require `DebugControl` / `ProcessSpawn` authority.".to_owned();
        if !self.config.adapters.is_empty() {
            description.push_str(" Configured adapters: ");
            description.push_str(&self.config.adapter_names());
            description.push('.');
        }
        let unconfined: Vec<&str> = self
            .config
            .adapters
            .iter()
            .filter(|adapter| adapter.execution_mode == DapExecutionMode::CleanEnvProcess)
            .map(|adapter| adapter.name.as_str())
            .collect();
        let has_unconfined = self.config.execution_mode == DapExecutionMode::CleanEnvProcess
            || !unconfined.is_empty();
        if has_unconfined {
            description.push_str(
                " The adapter and the debugged program are not sandboxed: they have the full access of the user.",
            );
            if !unconfined.is_empty() {
                description.push_str(" This applies to: ");
                description.push_str(&unconfined.join(", "));
                description.push('.');
            }
        }

        let has_confined_tcp_transport =
            matches!(
                self.config.default_transport,
                DapTransport::Tcp {
                    connect_only: false,
                    ..
                }
            ) || self.config.adapter_transports.values().any(|transport| {
                matches!(
                    transport,
                    DapTransport::Tcp {
                        connect_only: false,
                        ..
                    }
                )
            });

        let mut required_capabilities = if has_unconfined {
            full_access_capabilities().to_vec()
        } else {
            vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![
                    static_handle(DAP_ADAPTER_PROGRAM_HANDLE),
                    static_handle(DEBUG_CONTROL_HANDLE),
                ],
                allow_network: has_confined_tcp_transport,
            }]
        };
        required_capabilities.push(CapabilitySpec::FsRead {
            root_handle,
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        });

        ToolDescriptor {
            tool_id: DAP_TOOL_ID.to_owned(),
            description,
            input_schema_json: debug_tool_input_schema(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities,
        }
    }

    /// What the action needs, with the paths and the address that the call names. Starting an
    /// unconfined adapter, or running code through one, also needs the network and all files.
    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = DapToolInput::parse(arguments)?;
        let mut capabilities = input.classify()?.required_capabilities;
        let paths = [&input.program, &input.cwd, &input.file]
            .into_iter()
            .flatten()
            .map(|raw| self.relative_path(raw))
            .collect::<Result<Vec<_>, _>>()?;
        if !paths.is_empty() {
            capabilities.retain(|spec| !matches!(spec, CapabilitySpec::FsRead { .. }));
        }
        for path in paths {
            capabilities.push(CapabilitySpec::FsRead {
                root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
                subpath: Some(path),
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            });
        }
        let mut launch_transport = None;
        let has_full_access = match input.action {
            DebugAction::Launch | DebugAction::Attach => {
                let adapter = self.config.adapter_to_start(&input)?;
                let transport = self.config.transport_for_adapter(&adapter.name);
                launch_transport = Some(transport);
                adapter.execution_mode == DapExecutionMode::CleanEnvProcess
            }
            action => {
                action.can_run_code()
                    && self.may_reach_unconfined_adapter(input.session_id.as_deref())
            }
        };
        if has_full_access {
            capabilities.retain(|spec| !matches!(spec, CapabilitySpec::ProcessSpawn { .. }));
            capabilities.extend(full_access_capabilities());
        } else if let Some(DapTransport::Tcp {
            connect_only: false,
            ..
        }) = launch_transport
        {
            for spec in &mut capabilities {
                if let CapabilitySpec::ProcessSpawn { allow_network, .. } = spec {
                    *allow_network = true;
                }
            }
        }
        for origin in required_tcp_origins(input.action, &input, launch_transport.as_ref()) {
            capabilities.push(CapabilitySpec::NetworkConnect {
                origin,
                protocol: NetworkProtocol::Tcp,
                redirect_policy: RedirectPolicy::DenyAll,
            });
        }
        Ok(capabilities)
    }

    /// Calls on one debug session run one after the other. A call that names no session can use any,
    /// so it waits for all others.
    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let input = DapToolInput::parse(arguments).ok()?;
        let sessions = vec![static_handle("debug-sessions")];
        Some(match input.session_id {
            Some(session_id) => ConflictFootprint {
                read_resources: sessions,
                exclusive_lock_keys: vec![format!("debug-session:{}", session_id.trim())],
                ..ConflictFootprint::default()
            },
            None => ConflictFootprint {
                write_resources: sessions,
                ..ConflictFootprint::default()
            },
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "DAP debug action cancelled before execution".to_owned(),
            ));
        }

        let input = DapToolInput::parse(&invocation.arguments_json)?;

        // 1. Classify action (`Read`/`Low` vs `Exec`/`High` or `Critical`) & enforce base kernel
        //    and invocation capabilities without mutating session authority state.
        let classification = input.classify()?;
        self.authorize_base_action(&invocation, &classification)
            .await?;

        // 2. For `launch`/`attach`, resolve the adapter, check transport/unconfined authority,
        //    and validate workspace path containment BEFORE attenuating or caching any principal.
        let launch_target = if input.action.spawns_adapter() {
            let adapter = self.config.adapter_to_start(&input)?;
            let transport = self.config.transport_for_adapter(&adapter.name);
            if adapter.execution_mode == DapExecutionMode::CleanEnvProcess {
                self.authorize_unconfined_action(&invocation, input.action)?;
            } else {
                self.authorize_confined_transport(&invocation, input.action, &transport)?;
            }
            let tcp_origins = required_tcp_origins(input.action, &input, Some(&transport));
            if !tcp_origins.is_empty()
                && (self.config.require_invocation_grants
                    || !invocation.granted_capabilities.is_empty())
            {
                authorize_network_connect_origins_from_specs(
                    input.action,
                    &tcp_origins,
                    &invocation.granted_capabilities,
                )?;
            }
            if input.program.is_some() || input.cwd.is_some() {
                let workspace = self.root.as_ref().ok_or_else(|| {
                    DapError::InvalidArgument("the workspace directory is not valid".to_owned())
                })?;
                if let Some(ref raw_program) = input.program {
                    let _ = workspace.resolve_contained_path(raw_program)?;
                }
                if let Some(ref raw_cwd) = input.cwd {
                    let _ = workspace.resolve_contained_path(raw_cwd)?;
                }
            }
            let principal = self
                .adapter_principal_for_session(
                    invocation.session_id,
                    &classification,
                    adapter.execution_mode,
                    &transport,
                )
                .await?;
            Some(AuthorizedAdapterLaunch { adapter, principal })
        } else {
            None
        };

        let mgr = self.get_or_init_manager().await?;
        let caller = invocation.session_id;
        let mut dap_sid = input.session_id.clone();
        if input.action.can_run_code() {
            let (target, is_unconfined) = mgr.call_target(caller, dap_sid.as_deref()).await?;
            if is_unconfined {
                self.authorize_unconfined_action(&invocation, input.action)?;
            }
            // The call must not reach another session than the checked one.
            dap_sid = Some(target);
        }

        ctx.progress
            .emit(
                format!(
                    "executing DAP action `{}` (class={:?}, severity={:?})",
                    classification.action.as_str(),
                    classification.scheduling_class,
                    classification.approval_severity
                ),
                None,
                None,
            )
            .await?;

        // These wait only for answers, each with the request timeout. If one was dropped halfway, the
        // adapter would be killed before it could let go of the debugged program, or nobody would
        // know which breakpoints it has.
        let changes_session = matches!(
            input.action,
            DebugAction::Launch
                | DebugAction::Attach
                | DebugAction::SetBreakpoint
                | DebugAction::RemoveBreakpoint
                | DebugAction::SetFunctionBreakpoint
                | DebugAction::RemoveFunctionBreakpoint
                | DebugAction::SetInstructionBreakpoint
                | DebugAction::RemoveInstructionBreakpoint
                | DebugAction::SetDataBreakpoint
                | DebugAction::RemoveDataBreakpoint
                | DebugAction::Disconnect
                | DebugAction::Terminate
        );
        let config = Arc::clone(&self.config);
        let action = async move {
            config
                .run_action(
                    &mgr,
                    caller,
                    dap_sid.as_deref(),
                    input,
                    classification,
                    launch_target,
                )
                .await
        };
        if changes_session {
            // The RPC server drops this future when the host cancels the call. A task goes on.
            return tokio::spawn(action).await.unwrap_or_else(|error| {
                Err(SdkError::Internal(format!("debug action failed: {error}")))
            });
        }
        let mut cancel = ctx.cancel.clone();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SdkError::Cancelled(
                "debug action cancelled while it was running; the program may go on".to_owned(),
            )),
            result = action => result,
        }
    }
}
