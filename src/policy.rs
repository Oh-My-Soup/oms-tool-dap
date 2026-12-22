//! DAP action classifier (matching upstream `oh-my-soup/packages/coding-agent/src/tools/debug.ts`),
//! `oms-kernel` capability authorization, transitive adapter delegation (`DapAdapterPrincipal`),
//! and fail-closed workspace path containment (`DapWorkspaceRoot`)
//! (RFC-0001 v5 §4.3, §4.4 Slot 3, R6, R15, Phase 3).

use std::{
    future::Future,
    io,
    path::{Component, Path, PathBuf},
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use oms_confinement::{ConfinedChild, ConfinementPolicy};
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, FsConstraints, ResourceHandleId,
    SchedulingClass, SessionId,
};
use oms_kernel::{
    AuthorityLayers, CapFlags, CapabilitySet, KernelError, ResourceScope, admit_capability,
    delegate_capabilities,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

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
    SetInstructionBreakpoint,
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
            Self::SetInstructionBreakpoint => "set_instruction_breakpoint",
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
        | DebugAction::SetInstructionBreakpoint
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
    let mut has_debug_control_handle = false;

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
                let matches_debug = allowed_program_handles.iter().any(|handle| {
                    matches!(
                        handle.as_str(),
                        DEBUG_CONTROL_HANDLE | DAP_ADAPTER_PROGRAM_HANDLE
                    )
                });
                if matches_debug {
                    flags.process_spawn = true;
                    has_debug_control_handle = true;
                }
                if *allow_network {
                    flags.network_connect = true;
                }
                has_resource = true;
            }
            CapabilitySpec::SessionRead { .. } => {
                flags.session_read = true;
                // Allow pure `sessions` / `output` / read-only inspection when FsRead or SessionRead is granted.
                flags.fs_read = true;
                has_resource = true;
            }
            CapabilitySpec::Delegate { .. } => {
                flags.delegate = true;
                has_resource = true;
            }
            _ => {}
        }
    }

    if classification.requires_debug_control && !has_debug_control_handle {
        return Err(DapError::CapabilityDenied {
            action: classification.action.as_str().to_owned(),
            reason: format!(
                "action `{}` requires explicit ProcessSpawn(`{DEBUG_CONTROL_HANDLE}` | `{DAP_ADAPTER_PROGRAM_HANDLE}`) grant",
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

/// A child whose whole process tree can be killed. Tests implement it to make a kill fail.
trait KillChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send;
}

impl KillChild for ConfinedChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.kill_tree()
    }
}

/// Kill the child in every slot, even after one fails, and return the first error.
///
/// `slots` keeps the children that could not be killed, so another call retries them.
async fn kill_children<Child: KillChild>(
    slots: &mut Vec<Arc<Mutex<Option<Child>>>>,
) -> io::Result<Vec<ExitStatus>> {
    let mut statuses = Vec::with_capacity(slots.len());
    let mut failed = Vec::new();
    let mut first_error = None;
    for slot in &*slots {
        let mut guard = slot.lock().await;
        let Some(child) = guard.as_mut() else {
            continue;
        };
        let outcome = child.kill().await;
        match outcome {
            Ok(status) => {
                *guard = None;
                statuses.push(status);
            }
            Err(error) => {
                failed.push(Arc::clone(slot));
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    *slots = failed;
    match first_error {
        Some(error) => Err(error),
        None => Ok(statuses),
    }
}

/// Authority principal representing a spawned DAP debug adapter subprocess.
///
/// Uses [`oms_kernel::delegate_capabilities`] to enforce transitive non-amplification and
/// attaches [`ConfinedChild`] handles for immediate process-group termination on revocation.
#[derive(Debug)]
pub struct DapAdapterPrincipal {
    pub adapter_id: String,
    pub session_id: SessionId,
    pub auth_domain: AuthorizationDomain,
    pub parent_caps: CapabilitySet,
    pub granted_caps: CapabilitySet,
    revoked: AtomicBool,
    attached_children: Mutex<Vec<Arc<Mutex<Option<ConfinedChild>>>>>,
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
            revoked: AtomicBool::new(false),
            attached_children: Mutex::new(Vec::new()),
        })
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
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
        if !policy.read_write_paths.is_empty() && !self.granted_caps.flags.fs_write {
            return Err(DapError::InvalidPolicy {
                adapter_id: self.adapter_id.clone(),
                reason: "confinement policy grants read_write_paths without granted fs_write"
                    .to_owned(),
            });
        }
        Ok(())
    }

    pub async fn attach_child(
        &self,
        child_slot: Arc<Mutex<Option<ConfinedChild>>>,
    ) -> Result<(), DapError> {
        let mut guard = self.attached_children.lock().await;
        if self.is_revoked() {
            drop(guard);
            if let Some(mut child) = child_slot.lock().await.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the caller receives the Revoked error either way"
                )]
                let _ = child.kill_tree().await;
            }
            return Err(DapError::Revoked {
                adapter_id: self.adapter_id.clone(),
                session_id: self.session_id,
            });
        }
        guard.push(child_slot);
        Ok(())
    }

    /// Revoke parent authority and kill the process tree of every attached adapter.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, DapError> {
        self.revoked.store(true, Ordering::SeqCst);
        let mut slots = self.attached_children.lock().await;
        kill_children(&mut slots).await.map_err(|error| {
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
    lexical_root: PathBuf,
    canonical_root: Option<PathBuf>,
}

impl DapWorkspaceRoot {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, DapError> {
        let raw = root.as_ref();
        if !raw.is_absolute() {
            return Err(DapError::InvalidArgument(format!(
                "workspace_root `{}` must be an absolute path",
                raw.display()
            )));
        }
        let lexical_root = normalize_abs_no_parent(raw, "workspace_root")?;
        let canonical_root = std::fs::canonicalize(&lexical_root).ok();
        Ok(Self {
            lexical_root,
            canonical_root,
        })
    }

    pub fn as_path(&self) -> &Path {
        &self.lexical_root
    }

    fn effective_canonical_root(&self) -> Option<PathBuf> {
        self.canonical_root
            .clone()
            .or_else(|| std::fs::canonicalize(&self.lexical_root).ok())
    }

    /// Resolve a relative or absolute path (for `launch.program`, `cwd`, or breakpoint `file`)
    /// strictly inside `workspace_root`, rejecting `..`, `~`, NUL bytes, backslashes,
    /// outside-workspace absolute paths (`/etc/passwd`), and symlinks (including dangling symlinks)
    /// escaping the workspace.
    pub fn resolve_contained_path(&self, raw: &str) -> Result<PathBuf, DapError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DapError::InvalidArgument(
                "path must not be empty".to_owned(),
            ));
        }
        if trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(DapError::OutsideWorkspace {
                target: raw.to_owned(),
                reason: "NUL byte or backslash is forbidden".to_owned(),
            });
        }
        if trimmed.starts_with('~') {
            return Err(DapError::OutsideWorkspace {
                target: raw.to_owned(),
                reason: "home-directory tilde paths are outside workspace".to_owned(),
            });
        }

        let path = Path::new(trimmed);
        let candidate = if path.is_absolute() {
            normalize_abs_no_parent(path, raw)?
        } else {
            let rel = normalize_rel_no_parent(path, raw)?;
            self.lexical_root.join(rel)
        };

        let canon_root = self.effective_canonical_root();

        let (effective_root, effective_path) = if candidate.starts_with(&self.lexical_root) {
            (&self.lexical_root, candidate)
        } else if let Some(ref cr) = canon_root {
            if candidate.starts_with(cr) {
                (cr, candidate)
            } else {
                return Err(DapError::OutsideWorkspace {
                    target: raw.to_owned(),
                    reason: format!(
                        "resolved path `{}` is outside workspace `{}`",
                        candidate.display(),
                        self.lexical_root.display()
                    ),
                });
            }
        } else {
            return Err(DapError::OutsideWorkspace {
                target: raw.to_owned(),
                reason: format!(
                    "resolved path `{}` is outside workspace `{}`",
                    candidate.display(),
                    self.lexical_root.display()
                ),
            });
        };

        if let Some(ref cr) = canon_root {
            verify_no_symlink_escape(&effective_path, effective_root, cr, raw)?;
        }

        let rel = effective_path.strip_prefix(effective_root).map_err(|_| {
            DapError::OutsideWorkspace {
                target: raw.to_owned(),
                reason: "path is not beneath workspace root".to_owned(),
            }
        })?;

        Ok(if rel.as_os_str().is_empty() {
            self.lexical_root.clone()
        } else {
            self.lexical_root.join(rel)
        })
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

fn normalize_abs_no_parent(path: &Path, label: &str) -> Result<PathBuf, DapError> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg == ".." {
                    return Err(DapError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: "parent directory traversal `..` is forbidden".to_owned(),
                    });
                }
                out.push(seg);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(DapError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "parent directory traversal `..` is forbidden".to_owned(),
                });
            }
        }
    }
    Ok(out)
}

fn normalize_rel_no_parent(path: &Path, label: &str) -> Result<PathBuf, DapError> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg == ".." {
                    return Err(DapError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: "parent directory traversal `..` is forbidden".to_owned(),
                    });
                }
                out.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DapError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "parent directory traversal `..` is forbidden".to_owned(),
                });
            }
        }
    }
    Ok(out)
}

fn verify_no_symlink_escape(
    candidate: &Path,
    effective_root: &Path,
    canonical_root: &Path,
    label: &str,
) -> Result<(), DapError> {
    let mut cursor: Option<&Path> = Some(candidate);
    while let Some(ancestor) = cursor {
        if ancestor == effective_root || ancestor == canonical_root {
            break;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                let canon = std::fs::canonicalize(ancestor).map_err(|error| {
                    let kind = if meta.file_type().is_symlink() {
                        "dangling or unresolvable symlink"
                    } else {
                        "failed canonicalizing path"
                    };
                    DapError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: format!("{kind} `{}`: {error}", ancestor.display()),
                    }
                })?;
                if !canon.starts_with(canonical_root) {
                    return Err(DapError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: format!(
                            "symlink escapes workspace root (`{}` -> `{}`)",
                            ancestor.display(),
                            canon.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(DapError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: format!("failed inspecting path `{}`: {err}", ancestor.display()),
                });
            }
        }
        cursor = ancestor.parent();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    struct FakeChild {
        name: &'static str,
        failures_left: u32,
    }

    impl KillChild for FakeChild {
        fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
            ready(match self.failures_left.checked_sub(1) {
                Some(left) => {
                    self.failures_left = left;
                    Err(io::Error::other(self.name))
                }
                None => Ok(ExitStatus::default()),
            })
        }
    }

    fn slot(name: &'static str, failures_left: u32) -> Arc<Mutex<Option<FakeChild>>> {
        Arc::new(Mutex::new(Some(FakeChild {
            name,
            failures_left,
        })))
    }

    #[tokio::test]
    async fn failed_kill_does_not_stop_the_others_and_is_retried() {
        let second = slot("second", 0);
        let mut slots = vec![slot("first", 1), Arc::clone(&second), slot("third", 1)];

        let error = kill_children(&mut slots)
            .await
            .expect_err("a failed kill must be reported");
        assert_eq!(error.to_string(), "first");
        assert!(second.lock().await.is_none(), "second child must be killed");
        assert_eq!(slots.len(), 2, "failed children must stay tracked");

        let statuses = kill_children(&mut slots)
            .await
            .expect("the retry must kill the remaining children");
        assert_eq!(statuses.len(), 2);
        assert!(slots.is_empty());
    }
}
