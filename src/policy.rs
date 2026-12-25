//! DAP action classifier (matching upstream `oh-my-soup/packages/coding-agent/src/tools/debug.ts`),
//! `oms-kernel` capability authorization, transitive adapter delegation (`DapAdapterPrincipal`),
//! and fail-closed workspace path containment (`DapWorkspaceRoot`)
//! (RFC-0001 v5 §4.3, §4.4 Slot 3, R6, R15, Phase 3).

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    process::ExitStatus,
};

use oms_confinement::{ChildSlot, ConfinementPolicy, RevocableChildren, Revoked, TreeSlot};
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, FsConstraints, HOST_FILESYSTEM_HANDLE,
    NetworkProtocol, RelativeResourcePath, ResourceHandleId, SchedulingClass, SessionId,
};
use oms_kernel::{
    AuthorityLayers, CapFlags, CapabilitySet, KernelError, ResourceScope, admit_capability,
    delegate_capabilities,
};
use oms_platform_fs_safe::{
    ContainedPath, WorkspaceBoundary, WorkspacePathError, check_path_text, slash_text,
};
use serde::{Deserialize, Serialize};

use crate::{error::DapError, types::DapEvaluateContext};

/// Canonical program handle for spawned DAP debug adapter binaries.
pub const DAP_ADAPTER_PROGRAM_HANDLE: &str = "dap-adapter";

/// Canonical security capability handle authorizing mutating/execution debug control (`DebugControl`).
pub const DEBUG_CONTROL_HANDLE: &str = "debug-control";

/// Canonical workspace root handle advertised in `oms-module.toml` and `ToolDescriptor`.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Exact read-only DAP debug action names matching upstream `DEBUG_READONLY_ACTIONS`
/// in `oh-my-soup/packages/coding-agent/src/tools/debug.ts`.
pub const DEBUG_READONLY_ACTIONS: &[&str] = &[
    "sessions",
    "threads",
    "stack_trace",
    "scopes",
    "variables",
    "disassemble",
    "read_memory",
    "loaded_sources",
    "modules",
    "output",
];

/// Returns `true` iff `action_name` is in [`DEBUG_READONLY_ACTIONS`] (case-insensitive).
pub fn is_readonly_action_name(action_name: &str) -> bool {
    let trimmed = action_name.trim();
    DEBUG_READONLY_ACTIONS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(trimmed))
}

/// Supported DAP debug tool actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugAction {
    // Read-only inspection actions (`SchedulingClass::Read`, `ApprovalSeverity::Low`)
    Sessions,
    Threads,
    StackTrace,
    Scopes,
    Variables,
    Disassemble,
    ReadMemory,
    LoadedSources,
    Modules,
    Output,

    // Execution & mutating debug control actions (`SchedulingClass::Exec`)
    Launch,
    Attach,
    SetBreakpoint,
    RemoveBreakpoint,
    SetFunctionBreakpoint,
    RemoveFunctionBreakpoint,
    SetInstructionBreakpoint,
    RemoveInstructionBreakpoint,
    DataBreakpointInfo,
    SetDataBreakpoint,
    RemoveDataBreakpoint,
    Continue,
    StepOver,
    StepIn,
    StepOut,
    Pause,
    Evaluate,
    WriteMemory,
    CustomRequest,
    Disconnect,
    Terminate,
}

impl DebugAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::Threads => "threads",
            Self::StackTrace => "stack_trace",
            Self::Scopes => "scopes",
            Self::Variables => "variables",
            Self::Disassemble => "disassemble",
            Self::ReadMemory => "read_memory",
            Self::LoadedSources => "loaded_sources",
            Self::Modules => "modules",
            Self::Output => "output",
            Self::Launch => "launch",
            Self::Attach => "attach",
            Self::SetBreakpoint => "set_breakpoint",
            Self::RemoveBreakpoint => "remove_breakpoint",
            Self::SetFunctionBreakpoint => "set_function_breakpoint",
            Self::RemoveFunctionBreakpoint => "remove_function_breakpoint",
            Self::SetInstructionBreakpoint => "set_instruction_breakpoint",
            Self::RemoveInstructionBreakpoint => "remove_instruction_breakpoint",
            Self::DataBreakpointInfo => "data_breakpoint_info",
            Self::SetDataBreakpoint => "set_data_breakpoint",
            Self::RemoveDataBreakpoint => "remove_data_breakpoint",
            Self::Continue => "continue",
            Self::StepOver => "step_over",
            Self::StepIn => "step_in",
            Self::StepOut => "step_out",
            Self::Pause => "pause",
            Self::Evaluate => "evaluate",
            Self::WriteMemory => "write_memory",
            Self::CustomRequest => "custom_request",
            Self::Disconnect => "disconnect",
            Self::Terminate => "terminate",
        }
    }

    /// Whether the action starts a new debug adapter subprocess and therefore requires the
    /// [`DAP_ADAPTER_PROGRAM_HANDLE`] program handle rather than [`DEBUG_CONTROL_HANDLE`].
    pub(crate) const fn spawns_adapter(self) -> bool {
        matches!(self, Self::Launch | Self::Attach)
    }

    /// Whether the action can make the adapter of a running session execute code that the call
    /// chooses or resumes. Adapters for scripts run every expression, also for `watch`, and
    /// conditions of breakpoints.
    pub(crate) const fn can_run_code(self) -> bool {
        matches!(
            self,
            Self::SetBreakpoint
                | Self::SetFunctionBreakpoint
                | Self::SetInstructionBreakpoint
                | Self::DataBreakpointInfo
                | Self::SetDataBreakpoint
                | Self::Continue
                | Self::StepOver
                | Self::StepIn
                | Self::StepOut
                | Self::Evaluate
                | Self::WriteMemory
                | Self::CustomRequest
        )
    }
}

/// Authority tier required by a classified [`DebugAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugAuthorityTier {
    /// Read-only inspection of paused debuggee / session state (`FsRead` on workspace scope).
    ReadOnlyInspection,
    /// Execution or state-mutating debug control (`DebugControl` + `ProcessSpawn` + `FsRead`).
    DebugControlExec,
    /// Attaching to a live PID or remote port (`ApprovalSeverity::Critical`, `DebugControl` + `ProcessSpawn`).
    CriticalProcessAttach,
}

/// Result of classifying a DAP [`DebugAction`] (and optional [`DapEvaluateContext`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugActionClassification {
    pub action: DebugAction,
    pub evaluate_context: Option<DapEvaluateContext>,
    pub is_read_only: bool,
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub authority_tier: DebugAuthorityTier,
    pub requires_debug_control: bool,
    pub required_capabilities: Vec<CapabilitySpec>,
}

impl DebugActionClassification {
    /// Translate this classification's required security authority into an
    /// [`oms_kernel::CapabilitySet`] anchored at `workspace_scope`.
    pub fn required_kernel_capability_set(&self, workspace_scope: ResourceScope) -> CapabilitySet {
        let mut flags = CapFlags::empty();
        flags.fs_read = true;
        if self.requires_debug_control {
            flags.process_spawn = true;
        }
        CapabilitySet {
            flags,
            resource_scope: workspace_scope,
            secret_scope: ResourceScope::Empty,
        }
    }
}

/// Classify a [`DebugAction`] into its [`SchedulingClass`], [`ApprovalSeverity`], and
/// required [`CapabilitySpec`] / [`DebugAuthorityTier`].
///
/// Rules (matching upstream `debug.ts` + RFC-0001 v5 §4.3, R6):
/// - Read-only actions (`sessions`, `threads`, `stack_trace`, `scopes`, `variables`,
///   `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`):
///   `SchedulingClass::Read`, `ApprovalSeverity::Low`, `requires_debug_control = false`.
/// - `evaluate`:
///   - `watch` / `hover` / `variables` / `clipboard` -> read-only expression inspection
///     (`SchedulingClass::Read`, `ApprovalSeverity::Low`, `requires_debug_control = false`).
///   - `repl` (or omitted, since `repl` is the default) -> arbitrary debugger/inferior execution
///     (`SchedulingClass::Exec`, `ApprovalSeverity::High`, `requires_debug_control = true`).
/// - `attach`: `SchedulingClass::Exec`, `ApprovalSeverity::Critical`, `requires_debug_control = true`.
/// - All other mutating/execution actions (`launch`, `set_breakpoint`, `remove_breakpoint`,
///   `set_instruction_breakpoint`, `continue`, `step_over`, `step_in`, `step_out`, `pause`,
///   `write_memory`, `custom_request`, `disconnect`, `terminate`):
///   `SchedulingClass::Exec`, `ApprovalSeverity::High`, `requires_debug_control = true`.
#[expect(
    clippy::expect_used,
    reason = "handle ids are built from non-empty static constants, so construction cannot fail"
)]
pub fn classify_debug_action(
    action: DebugAction,
    eval_context: Option<DapEvaluateContext>,
) -> DebugActionClassification {
    let root_handle =
        ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static workspace handle valid");
    let adapter_handle =
        ResourceHandleId::new(DAP_ADAPTER_PROGRAM_HANDLE).expect("static adapter handle valid");
    let debug_ctrl_handle =
        ResourceHandleId::new(DEBUG_CONTROL_HANDLE).expect("static debug-control handle valid");

    let fs_read_spec = CapabilitySpec::FsRead {
        root_handle,
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    };

    let exec_specs = || {
        vec![
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![adapter_handle.clone(), debug_ctrl_handle.clone()],
                allow_network: false,
            },
            fs_read_spec.clone(),
        ]
    };

    match action {
        DebugAction::Sessions
        | DebugAction::Threads
        | DebugAction::StackTrace
        | DebugAction::Scopes
        | DebugAction::Variables
        | DebugAction::Disassemble
        | DebugAction::ReadMemory
        | DebugAction::LoadedSources
        | DebugAction::Modules
        | DebugAction::Output => DebugActionClassification {
            action,
            evaluate_context: None,
            is_read_only: true,
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            authority_tier: DebugAuthorityTier::ReadOnlyInspection,
            requires_debug_control: false,
            required_capabilities: vec![fs_read_spec],
        },

        DebugAction::Evaluate => {
            let ctx = eval_context.unwrap_or(DapEvaluateContext::Repl);
            if ctx.requires_exec_authority() {
                DebugActionClassification {
                    action,
                    evaluate_context: Some(ctx),
                    is_read_only: false,
                    scheduling_class: SchedulingClass::Exec,
                    approval_severity: ApprovalSeverity::High,
                    authority_tier: DebugAuthorityTier::DebugControlExec,
                    requires_debug_control: true,
                    required_capabilities: exec_specs(),
                }
            } else {
                DebugActionClassification {
                    action,
                    evaluate_context: Some(ctx),
                    is_read_only: true,
                    scheduling_class: SchedulingClass::Read,
                    approval_severity: ApprovalSeverity::Low,
                    authority_tier: DebugAuthorityTier::ReadOnlyInspection,
                    requires_debug_control: false,
                    required_capabilities: vec![fs_read_spec],
                }
            }
        }

        DebugAction::Attach => DebugActionClassification {
            action,
            evaluate_context: None,
            is_read_only: false,
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            authority_tier: DebugAuthorityTier::CriticalProcessAttach,
            requires_debug_control: true,
            required_capabilities: exec_specs(),
        },

        DebugAction::Launch
        | DebugAction::SetBreakpoint
        | DebugAction::RemoveBreakpoint
        | DebugAction::SetFunctionBreakpoint
        | DebugAction::RemoveFunctionBreakpoint
        | DebugAction::SetInstructionBreakpoint
        | DebugAction::RemoveInstructionBreakpoint
        | DebugAction::DataBreakpointInfo
        | DebugAction::SetDataBreakpoint
        | DebugAction::RemoveDataBreakpoint
        | DebugAction::Continue
        | DebugAction::StepOver
        | DebugAction::StepIn
        | DebugAction::StepOut
        | DebugAction::Pause
        | DebugAction::WriteMemory
        | DebugAction::CustomRequest
        | DebugAction::Disconnect
        | DebugAction::Terminate => DebugActionClassification {
            action,
            evaluate_context: None,
            is_read_only: false,
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::High,
            authority_tier: DebugAuthorityTier::DebugControlExec,
            requires_debug_control: true,
            required_capabilities: exec_specs(),
        },
    }
}

/// Whether `allowed_program_handles` authorizes `action`.
///
/// `launch` and `attach` spawn a debug adapter subprocess and require
/// [`DAP_ADAPTER_PROGRAM_HANDLE`] explicitly; other debug actions control an existing adapter
/// and accept either [`DEBUG_CONTROL_HANDLE`] or [`DAP_ADAPTER_PROGRAM_HANDLE`].
pub(crate) fn authorizes_program_handle_for_action(
    action: DebugAction,
    allowed_program_handles: &[ResourceHandleId],
) -> bool {
    if action.spawns_adapter() {
        allowed_program_handles
            .iter()
            .any(|handle| handle.as_str() == DAP_ADAPTER_PROGRAM_HANDLE)
    } else {
        allowed_program_handles.iter().any(|handle| {
            matches!(
                handle.as_str(),
                DEBUG_CONTROL_HANDLE | DAP_ADAPTER_PROGRAM_HANDLE
            )
        })
    }
}

/// Kernel capability set required to start or run code in an unconfined (`CleanEnvProcess`)
/// debug adapter, which has unrestricted filesystem, process, and network access.
pub(crate) fn unconfined_kernel_capability_set(workspace_scope: ResourceScope) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.fs_write = true;
    flags.process_spawn = true;
    flags.network_connect = true;
    CapabilitySet {
        flags,
        resource_scope: workspace_scope,
        secret_scope: ResourceScope::Empty,
    }
}

/// Evaluate `oms_kernel::admit_capability` for starting or running code in an unconfined
/// (`CleanEnvProcess`) debug adapter against `layers`.
pub(crate) fn authorize_unconfined_action_with_kernel(
    action: DebugAction,
    layers: &AuthorityLayers,
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, DapError> {
    let required = unconfined_kernel_capability_set(workspace_scope);
    let eff = layers.effective();
    if !eff.flags.fs_read {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "unconfined debug adapter requires `FsRead` capability grant".to_owned(),
        });
    }
    if !eff.flags.process_spawn {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "unconfined debug adapter requires `ProcessSpawn` capability grant".to_owned(),
        });
    }
    if !eff.flags.fs_write {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "unconfined debug adapter requires `FsWrite` capability grant".to_owned(),
        });
    }
    if !eff.flags.network_connect {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "unconfined debug adapter requires `NetworkConnect` capability grant"
                .to_owned(),
        });
    }
    admit_capability(layers, &required).map_err(|_| DapError::CapabilityDenied {
        action: action.as_str().to_owned(),
        reason: "requested workspace scope exceeds effective session authority".to_owned(),
    })
}

/// Kernel capability set required to launch an OS-confined socket DAP adapter.
///
/// Confined TCP requires `network_connect`; confined Unix domain socket additionally requires
/// `fs_write` for its private `0700` socket directory.
pub(crate) fn confined_socket_kernel_capability_set(
    workspace_scope: ResourceScope,
    needs_network: bool,
    needs_fs_write: bool,
) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.process_spawn = true;
    flags.network_connect = needs_network;
    flags.fs_write = needs_fs_write;
    CapabilitySet {
        flags,
        resource_scope: workspace_scope,
        secret_scope: ResourceScope::Empty,
    }
}

/// Evaluate `oms_kernel::admit_capability` for starting an OS-confined socket DAP adapter against
/// `layers`.
pub(crate) fn authorize_confined_socket_with_kernel(
    action: DebugAction,
    needs_network: bool,
    needs_fs_write: bool,
    layers: &AuthorityLayers,
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, DapError> {
    let required =
        confined_socket_kernel_capability_set(workspace_scope, needs_network, needs_fs_write);
    let eff = layers.effective();
    if needs_network && !eff.flags.network_connect {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "confined socket DAP adapter requires `NetworkConnect` capability grant"
                .to_owned(),
        });
    }
    if needs_fs_write && !eff.flags.fs_write {
        return Err(DapError::CapabilityDenied {
            action: action.as_str().to_owned(),
            reason: "confined Unix socket DAP adapter requires `FsWrite` capability grant"
                .to_owned(),
        });
    }
    admit_capability(layers, &required).map_err(|_| DapError::CapabilityDenied {
        action: action.as_str().to_owned(),
        reason: "requested workspace scope exceeds effective session authority".to_owned(),
    })
}

/// Validate that explicit invocation [`CapabilitySpec`] grants authorize an OS-confined socket
/// DAP adapter (`ProcessSpawn(dap-adapter, allow_network: true)`, plus `FsWrite` for Unix sockets).
pub(crate) fn authorize_confined_socket_from_specs(
    action: DebugAction,
    needs_network: bool,
    needs_fs_write: bool,
    granted_specs: &[CapabilitySpec],
) -> Result<(), DapError> {
    if needs_network {
        let has_net_spawn = granted_specs.iter().any(|spec| {
            matches!(
                spec,
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles,
                    allow_network: true,
                } if authorizes_program_handle_for_action(action, allowed_program_handles)
            )
        });
        if !has_net_spawn {
            return Err(DapError::CapabilityDenied {
                action: action.as_str().to_owned(),
                reason: format!(
                    "confined socket DAP adapter requires ProcessSpawn(`{DAP_ADAPTER_PROGRAM_HANDLE}`, allow_network=true) grant"
                ),
            });
        }
    }
    if needs_fs_write {
        let has_fs_write = granted_specs.iter().any(|spec| {
            matches!(
                spec,
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath,
                    max_write_bytes: None,
                } if matches!(
                    root_handle.as_str(),
                    WORKSPACE_ROOT_HANDLE | HOST_FILESYSTEM_HANDLE
                ) && subpath.as_ref().is_none_or(RelativeResourcePath::is_root)
            )
        });
        if !has_fs_write {
            return Err(DapError::CapabilityDenied {
                action: action.as_str().to_owned(),
                reason: format!(
                    "confined socket DAP adapter requires an unrestricted `FsWrite` grant on `{WORKSPACE_ROOT_HANDLE}` or `{HOST_FILESYSTEM_HANDLE}`"
                ),
            });
        }
    }
    Ok(())
}

/// Validate that explicit invocation [`CapabilitySpec`] grants authorize every required TCP
/// `NetworkConnect` origin declared by `invocation_capabilities()` (e.g. fixed-port TCP transport
/// or TCP `attach` with `port`).
pub(crate) fn authorize_network_connect_origins_from_specs(
    action: DebugAction,
    required_origins: &[String],
    granted_specs: &[CapabilitySpec],
) -> Result<(), DapError> {
    for expected_origin in required_origins {
        let matched = granted_specs.iter().any(|spec| {
            matches!(
                spec,
                CapabilitySpec::NetworkConnect {
                    origin,
                    protocol: NetworkProtocol::Tcp,
                    ..
                } if origin.eq_ignore_ascii_case(expected_origin)
            )
        });
        if !matched {
            return Err(DapError::CapabilityDenied {
                action: action.as_str().to_owned(),
                reason: format!(
                    "action `{}` requires explicit `NetworkConnect` (TCP) grant for `{expected_origin}`",
                    action.as_str()
                ),
            });
        }
    }
    Ok(())
}

/// Evaluate `oms_kernel::admit_capability` for a classified [`DebugAction`] against `layers`.
///
/// Read-only inspection actions (`stack_trace`, `variables`, `evaluate(watch)`, etc.) succeed
/// under a read-only grant (`fs_read = true, process_spawn = false`), whereas `launch`, `attach`,
/// `evaluate(repl)`, breakpoint mutations, and stepping fail closed without `process_spawn`!
pub fn authorize_debug_action_with_kernel(
    classification: &DebugActionClassification,
    layers: &AuthorityLayers,
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, DapError> {
    let required = classification.required_kernel_capability_set(workspace_scope);
    let eff = layers.effective();
    if classification.requires_debug_control && !eff.flags.process_spawn {
        return Err(DapError::CapabilityDenied {
            action: classification.action.as_str().to_owned(),
            reason: "action requires `DebugControl` / `ProcessSpawn` capability grant".to_owned(),
        });
    }
    if !eff.flags.fs_read {
        return Err(DapError::CapabilityDenied {
            action: classification.action.as_str().to_owned(),
            reason: "action requires `FsRead` workspace inspection capability grant".to_owned(),
        });
    }
    admit_capability(layers, &required).map_err(|_| DapError::CapabilityDenied {
        action: classification.action.as_str().to_owned(),
        reason: "requested workspace scope exceeds effective session authority".to_owned(),
    })
}

/// Validate a [`DebugActionClassification`] against explicit [`CapabilitySpec`] grants carried
/// on a [`oms_contracts::ToolInvocation`] (and run `oms_kernel::admit_capability`).
pub fn authorize_debug_action_from_specs(
    classification: &DebugActionClassification,
    granted_specs: &[CapabilitySpec],
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, DapError> {
    let mut flags = CapFlags::empty();
    let mut has_resource = false;
    let mut has_program_handle = false;

    for spec in granted_specs {
        match spec {
            CapabilitySpec::FsRead { .. } => {
                flags.fs_read = true;
                has_resource = true;
            }
            CapabilitySpec::FsWrite { .. } => {
                flags.fs_write = true;
                has_resource = true;
            }
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                allow_network,
            } => {
                if authorizes_program_handle_for_action(
                    classification.action,
                    allowed_program_handles,
                ) {
                    flags.process_spawn = true;
                    has_program_handle = true;
                    if *allow_network {
                        flags.network_connect = true;
                    }
                    has_resource = true;
                }
            }
            CapabilitySpec::SessionRead { .. } => {
                flags.session_read = true;
                // Allow pure `sessions` / `output` / read-only inspection when FsRead or SessionRead is granted.
                flags.fs_read = true;
                has_resource = true;
            }
            CapabilitySpec::NetworkConnect { .. } => {
                flags.network_connect = true;
                has_resource = true;
            }
            CapabilitySpec::Delegate { .. } => {
                flags.delegate = true;
                has_resource = true;
            }
            _ => {}
        }
    }

    if classification.requires_debug_control && !has_program_handle {
        let required_handles = if classification.action.spawns_adapter() {
            format!("`{DAP_ADAPTER_PROGRAM_HANDLE}`")
        } else {
            format!("`{DEBUG_CONTROL_HANDLE}` | `{DAP_ADAPTER_PROGRAM_HANDLE}`")
        };
        return Err(DapError::CapabilityDenied {
            action: classification.action.as_str().to_owned(),
            reason: format!(
                "action `{}` requires explicit ProcessSpawn({required_handles}) grant",
                classification.action.as_str()
            ),
        });
    }

    let inv_set = CapabilitySet {
        flags,
        resource_scope: if has_resource {
            workspace_scope
        } else {
            ResourceScope::Empty
        },
        secret_scope: ResourceScope::Empty,
    };

    let layers = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: inv_set,
        parent: CapabilitySet::unbounded(),
        invocation: inv_set,
    };
    authorize_debug_action_with_kernel(classification, &layers, workspace_scope)
}

/// Authority principal representing a spawned DAP debug adapter subprocess.
///
/// Uses [`oms_kernel::delegate_capabilities`] to enforce transitive non-amplification and
/// attaches the adapter processes, confined or not, for immediate process tree termination on
/// revocation.
#[derive(Debug)]
pub struct DapAdapterPrincipal {
    pub adapter_id: String,
    pub session_id: SessionId,
    pub auth_domain: AuthorizationDomain,
    pub parent_caps: CapabilitySet,
    pub granted_caps: CapabilitySet,
    children: RevocableChildren,
}

impl DapAdapterPrincipal {
    /// Attenuate `parent_caps` to `requested_adapter_caps` via [`oms_kernel::delegate_capabilities`].
    pub fn attenuate(
        adapter_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        parent_caps: CapabilitySet,
        requested_adapter_caps: CapabilitySet,
    ) -> Result<Self, DapError> {
        let adapter_id = adapter_id.into();
        let granted_caps = delegate_capabilities(&parent_caps, &requested_adapter_caps).map_err(
            |err| match err {
                KernelError::DelegationDenied => DapError::DelegationDenied {
                    adapter_id: adapter_id.clone(),
                    reason: "parent capability set lacks Delegate permission".to_owned(),
                },
                KernelError::AuthorityAmplification => DapError::AuthorityAmplification {
                    adapter_id: adapter_id.clone(),
                    reason: "requested DAP adapter capabilities exceed parent session authority"
                        .to_owned(),
                },
                other => DapError::AuthorityAmplification {
                    adapter_id: adapter_id.clone(),
                    reason: format!("kernel delegation rejected: {other:?}"),
                },
            },
        )?;

        if !granted_caps.flags.process_spawn || !granted_caps.flags.fs_read {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "DAP adapter principal requires both `process_spawn` and `fs_read`"
                    .to_owned(),
            });
        }

        Ok(Self {
            adapter_id,
            session_id,
            auth_domain,
            parent_caps,
            granted_caps,
            children: RevocableChildren::new(),
        })
    }

    pub fn is_revoked(&self) -> bool {
        self.children.is_revoked()
    }

    pub fn check_active(&self) -> Result<(), DapError> {
        if self.is_revoked() {
            return Err(DapError::Revoked {
                adapter_id: self.adapter_id.clone(),
                session_id: self.session_id,
            });
        }
        Ok(())
    }

    pub fn validate_confinement_policy(&self, policy: &ConfinementPolicy) -> Result<(), DapError> {
        if policy.authorization_domain_id != self.auth_domain.as_str() {
            return Err(DapError::InvalidPolicy {
                adapter_id: self.adapter_id.clone(),
                reason: "confinement authorization_domain_id mismatches principal".to_owned(),
            });
        }
        if policy.allow_network && !self.granted_caps.flags.network_connect {
            return Err(DapError::InvalidPolicy {
                adapter_id: self.adapter_id.clone(),
                reason: "confinement policy enables allow_network without granted network_connect"
                    .to_owned(),
            });
        }
        if policy.allow_network && policy.allow_unix_sockets {
            return Err(DapError::InvalidPolicy {
                adapter_id: self.adapter_id.clone(),
                reason: "confinement policy must disable allow_unix_sockets when allow_network is enabled"
                    .to_owned(),
            });
        }
        if !policy.read_write_paths.is_empty() && !self.granted_caps.flags.fs_write {
            return Err(DapError::InvalidPolicy {
                adapter_id: self.adapter_id.clone(),
                reason: "confinement policy grants read_write_paths without granted fs_write"
                    .to_owned(),
            });
        }
        Ok(())
    }

    pub async fn attach_child(&self, child_slot: ChildSlot) -> Result<(), DapError> {
        self.children
            .attach(child_slot)
            .await
            .map_err(|Revoked| self.revoked_error())
    }

    /// Attach an unconfined child so [`Self::revoke_parent`] immediately kills its process tree.
    pub async fn attach_unconfined_child(&self, tree_slot: TreeSlot) -> Result<(), DapError> {
        self.children
            .attach_tree(tree_slot)
            .await
            .map_err(|Revoked| self.revoked_error())
    }

    fn revoked_error(&self) -> DapError {
        DapError::Revoked {
            adapter_id: self.adapter_id.clone(),
            session_id: self.session_id,
        }
    }

    /// Revoke parent authority and kill the process tree of every attached adapter.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, DapError> {
        self.children.revoke().await.map_err(|error| {
            DapError::Io(format!("kill_tree failed during DAP revocation: {error}"))
        })
    }
}

// ============================================================================
// Fail-Closed Workspace Path Containment (`launch.program`, `cwd`, `file`)
// ============================================================================

/// Authorized workspace root enforcing lexical + symlink-safe containment on
/// `launch.program`, `cwd`, and breakpoint source `file` paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DapWorkspaceRoot {
    boundary: WorkspaceBoundary,
}

impl DapWorkspaceRoot {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, DapError> {
        let boundary = WorkspaceBoundary::new(root.as_ref())
            .map_err(|error| path_error(error, "workspace_root"))?;
        Ok(Self { boundary })
    }

    pub fn as_path(&self) -> &Path {
        self.boundary.as_path()
    }

    /// Canonical path of the workspace root (`None` if the directory does not exist yet).
    /// On Windows, strips the `\\?\` verbatim prefix via [`WorkspaceBoundary`].
    pub(crate) fn canonical_root(&self) -> Option<Cow<'_, Path>> {
        self.boundary.canonical_root()
    }

    /// Resolve a workspace-contained path into both its absolute and workspace-relative forms
    /// via [`WorkspaceBoundary`], rejecting `..`, `~`, forbidden characters, outside-workspace
    /// paths, and escaping or dangling symlinks.
    pub(crate) fn resolve_contained(&self, raw: &str) -> Result<ContainedPath, DapError> {
        check_path_text(raw)
            .and_then(|text| self.boundary.resolve(Path::new(text)))
            .map_err(|error| path_error(error, raw))
    }

    /// Resolve a relative or absolute path (for `launch.program`, `cwd`, or breakpoint `file`)
    /// strictly inside `workspace_root`, rejecting `..`, `~`, NUL bytes, backslashes (except as the
    /// separator on Windows), outside-workspace absolute paths (`/etc/passwd`), and symlinks
    /// (including dangling symlinks) escaping the workspace.
    pub fn resolve_contained_path(&self, raw: &str) -> Result<PathBuf, DapError> {
        Ok(self.resolve_contained(raw)?.absolute)
    }

    /// Workspace-relative form of a path, without looking at the filesystem.
    /// [`Self::resolve_contained_path`] still has to check it for symlinks.
    ///
    /// # Errors
    ///
    /// If the path uses `..` or lies outside the workspace.
    pub fn relative_without_io(&self, raw: &str) -> Result<RelativeResourcePath, DapError> {
        let outside = || DapError::OutsideWorkspace {
            target: raw.to_owned(),
            reason: "use a path relative to the workspace".to_owned(),
        };
        let relative = check_path_text(raw)
            .and_then(|text| self.boundary.relative_without_io(Path::new(text)))
            .map_err(|error| match error {
                WorkspacePathError::OutsideRoot { .. } => outside(),
                other => path_error(other, raw),
            })?;
        slash_text(&relative)
            .and_then(|text| RelativeResourcePath::parse(text).ok())
            .ok_or_else(outside)
    }

    /// Resolve and validate `launch.program`: must lie strictly inside `workspace_root`
    /// and must not be the workspace directory itself (unless `accepts_directory_program`).
    pub fn resolve_launch_program(
        &self,
        raw_program: &str,
        accepts_directory_program: bool,
    ) -> Result<PathBuf, DapError> {
        let resolved = self.resolve_contained_path(raw_program)?;
        if !accepts_directory_program && resolved.is_dir() {
            return Err(DapError::InvalidArgument(format!(
                "launch program `{}` resolves to a directory",
                resolved.display()
            )));
        }
        Ok(resolved)
    }
}

fn path_error(error: WorkspacePathError, target: &str) -> DapError {
    let reason = match error {
        WorkspacePathError::RootNotAbsolute { .. } | WorkspacePathError::Empty => {
            return DapError::InvalidArgument(error.to_string());
        }
        WorkspacePathError::OutsideRoot { path, root } => format!(
            "resolved path `{}` is outside workspace `{}`",
            path.display(),
            root.display()
        ),
        other => other.to_string(),
    };
    DapError::OutsideWorkspace {
        target: target.to_owned(),
        reason,
    }
}
