//! Slot 3 `DapTool` (`oms_sdk::Tool`) exposing the Debug Adapter Protocol session manager
//! with pre-execution action classification (`DEBUG_READONLY_ACTIONS` vs `Exec` / `Critical`),
//! `oms-kernel` capability admission, fail-closed workspace path containment, and structured
//! output rendering (faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/debug.ts`).

use std::{path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::Engine as _;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ContentBlock, FsConstraints, MountMode,
    ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::{
    client::{DEFAULT_DAP_REQUEST_TIMEOUT, DapClientConfig},
    error::DapError,
    framing::DEFAULT_MAX_FRAME_BYTES,
    policy::{
        DAP_ADAPTER_PROGRAM_HANDLE, DEBUG_CONTROL_HANDLE, DapAdapterPrincipal, DebugAction,
        DebugActionClassification, WORKSPACE_ROOT_HANDLE, authorize_debug_action_from_specs,
        authorize_debug_action_with_kernel, classify_debug_action,
    },
    session::{DapAttachRequest, DapExecutionMode, DapLaunchRequest, DapSessionManager},
    types::{
        DEFAULT_MAX_OUTPUT_BYTES, DapContinueOutcome, DapEvaluateContext, DapSessionStatus,
        DapSessionSummary,
    },
};

/// Canonical tool identifier advertised by [`DapTool`].
pub const DAP_TOOL_ID: &str = "debug";

/// Configuration for [`DapTool`].
#[derive(Debug, Clone)]
pub struct DapToolConfig {
    /// Authorized workspace root directory.
    pub workspace_dir: PathBuf,
    /// Configured debug adapter executable path (e.g. `lldb-dap`, `gdb`, `oms_mock_dap_adapter`).
    pub adapter_program: Option<PathBuf>,
    /// Default arguments passed to the debug adapter executable.
    pub adapter_args: Vec<String>,
    /// Default logical adapter name reported in session summaries.
    pub default_adapter_name: String,
    /// Per-request DAP command timeout.
    pub request_timeout: Duration,
    /// Maximum DAP `Content-Length` frame bytes (checked pre-allocation).
    pub max_frame_bytes: usize,
    /// Bounded output ring buffer bytes per session.
    pub max_output_bytes: usize,
    /// Subprocess execution mode (`CleanEnvProcess` or `OsConfined`).
    pub execution_mode: DapExecutionMode,
    /// Whether `launch.program` may resolve to a package directory (e.g. Go `dlv`).
    pub accepts_directory_program: bool,
    /// Workspace [`ResourceScope`] for `oms-kernel` capability checks.
    pub workspace_scope: ResourceScope,
    /// Optional 6-layer [`AuthorityLayers`] enforced via `oms_kernel::admit_capability`.
    pub authority_layers: Option<AuthorityLayers>,
    /// Optional parent [`CapabilitySet`] used for transitive adapter attenuation.
    pub parent_capabilities: Option<CapabilitySet>,
    /// Require explicit `granted_capabilities` on every `ToolInvocation`.
    pub require_invocation_grants: bool,
}

impl DapToolConfig {
    /// Construct a new [`DapToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            adapter_program: None,
            adapter_args: Vec::new(),
            default_adapter_name: "dap-adapter".to_owned(),
            request_timeout: DEFAULT_DAP_REQUEST_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            execution_mode: DapExecutionMode::CleanEnvProcess,
            accepts_directory_program: false,
            workspace_scope: ResourceScope::Single(1),
            authority_layers: None,
            parent_capabilities: None,
            require_invocation_grants: false,
        }
    }

    /// Configure the debug adapter binary, name, and arguments.
    pub fn with_adapter_command<I, S>(
        mut self,
        adapter_name: impl Into<String>,
        program: impl Into<PathBuf>,
        args: I,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.default_adapter_name = adapter_name.into();
        self.adapter_program = Some(program.into());
        self.adapter_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Override per-request DAP command timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override maximum `Content-Length` frame bytes.
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(64);
        self
    }

    /// Override per-session bounded output ring capacity in bytes.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(16);
        self
    }

    /// Configure subprocess confinement mode (`CleanEnvProcess` or `OsConfined`).
    pub fn with_execution_mode(mut self, mode: DapExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Enforce 6-layer `oms-kernel` capability admission on every action.
    pub fn with_authority_layers(
        mut self,
        layers: AuthorityLayers,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.authority_layers = Some(layers);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Enforce transitive capability attenuation from `parent_caps` when spawning adapters.
    pub fn with_parent_capabilities(
        mut self,
        parent_caps: CapabilitySet,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.parent_capabilities = Some(parent_caps);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Require explicit `granted_capabilities` on every `ToolInvocation`.
    pub fn with_require_invocation_grants(mut self, require: bool) -> Self {
        self.require_invocation_grants = require;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DapToolInput {
    action: DebugAction,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    adapter: Option<String>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    stop_on_entry: Option<bool>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    hit_condition: Option<String>,
    #[serde(default)]
    instruction_reference: Option<String>,
    #[serde(default)]
    offset: Option<i64>,
    #[serde(default)]
    instruction_offset: Option<i64>,
    #[serde(default)]
    instruction_count: Option<u32>,
    #[serde(default)]
    resolve_symbols: Option<bool>,
    #[serde(default)]
    memory_reference: Option<String>,
    #[serde(default)]
    count: Option<u32>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    thread_id: Option<u64>,
    #[serde(default)]
    frame_id: Option<u64>,
    #[serde(default)]
    scope_id: Option<u64>,
    #[serde(default)]
    variable_ref: Option<u64>,
    #[serde(default)]
    levels: Option<u32>,
    #[serde(default)]
    pid: Option<u64>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    start_module: Option<u32>,
    #[serde(default)]
    module_count: Option<u32>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// Slot 3 DAP debug tool (`oms_sdk::Tool`).
pub struct DapTool {
    config: DapToolConfig,
    manager: Mutex<Option<Arc<DapSessionManager>>>,
}

impl DapTool {
    /// Construct a new [`DapTool`] (lazily initializing [`DapSessionManager`] on first `execute`
    /// so zero-FS confined handshakes require zero startup disk access).
    pub fn new(config: DapToolConfig) -> Self {
        Self {
            config,
            manager: Mutex::new(None),
        }
    }

    /// Construct a [`DapTool`] sharing a pre-existing [`DapSessionManager`].
    pub fn with_session_manager(config: DapToolConfig, manager: Arc<DapSessionManager>) -> Self {
        Self {
            config,
            manager: Mutex::new(Some(manager)),
        }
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

    async fn get_or_init_manager(&self) -> Result<Arc<DapSessionManager>, DapError> {
        let mut guard = self.manager.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }

        let mut client_cfg = DapClientConfig::for_workspace(&self.config.workspace_dir);
        client_cfg.request_timeout = self.config.request_timeout;
        client_cfg.max_frame_bytes = self.config.max_frame_bytes;
        client_cfg.max_output_bytes = self.config.max_output_bytes;

        let mgr = Arc::new(DapSessionManager::new(
            &self.config.workspace_dir,
            client_cfg,
            self.config.execution_mode,
        )?);
        *guard = Some(Arc::clone(&mgr));
        Ok(mgr)
    }

    fn authorize_action(
        &self,
        invocation: &ToolInvocation,
        classification: &DebugActionClassification,
    ) -> Result<Option<Arc<DapAdapterPrincipal>>, DapError> {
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

        if matches!(
            classification.action,
            DebugAction::Launch | DebugAction::Attach
        ) {
            if let Some(parent_caps) = self.config.parent_capabilities {
                let auth_domain = AuthorizationDomain::new(format!(
                    "oms-tool-dap-s{}",
                    invocation.session_id.as_u64()
                ))
                .map_err(|error| DapError::InvalidArgument(error.to_string()))?;
                let requested =
                    classification.required_kernel_capability_set(self.config.workspace_scope);
                let principal = DapAdapterPrincipal::attenuate(
                    &self.config.default_adapter_name,
                    invocation.session_id,
                    auth_domain,
                    parent_caps,
                    requested,
                )?;
                return Ok(Some(Arc::new(principal)));
            } else if self.config.execution_mode == DapExecutionMode::OsConfined {
                let mut parent_flags = CapFlags::empty();
                parent_flags.fs_read = true;
                parent_flags.process_spawn = true;
                parent_flags.delegate = true;
                let parent_caps = CapabilitySet {
                    flags: parent_flags,
                    resource_scope: self.config.workspace_scope,
                    secret_scope: ResourceScope::Empty,
                };
                let auth_domain = AuthorizationDomain::new(format!(
                    "oms-tool-dap-s{}",
                    invocation.session_id.as_u64()
                ))
                .map_err(|error| DapError::InvalidArgument(error.to_string()))?;
                let requested =
                    classification.required_kernel_capability_set(self.config.workspace_scope);
                let principal = DapAdapterPrincipal::attenuate(
                    &self.config.default_adapter_name,
                    invocation.session_id,
                    auth_domain,
                    parent_caps,
                    requested,
                )?;
                return Ok(Some(Arc::new(principal)));
            }
        }

        Ok(None)
    }
}

fn format_summary_lines(summary: &DapSessionSummary) -> Vec<String> {
    let mut lines = vec![format!(
        "Session `{}` [{}] (adapter={})",
        summary.session_id,
        summary.status.as_str(),
        summary.adapter
    )];
    if let Some(ref prog) = summary.program {
        lines.push(format!("Program: {prog}"));
    }
    if let Some(ref reason) = summary.stop_reason {
        lines.push(format!(
            "Stopped: reason={reason}{}",
            summary
                .thread_id
                .map_or_default(|tid| format!(", thread={tid}"))
        ));
    }
    lines
}

fn format_continue_outcome(outcome: &DapContinueOutcome, verb: &str) -> String {
    let mut lines = format_summary_lines(&outcome.snapshot);
    if outcome.timed_out {
        lines.push(format!("{verb}: debuggee is still running after timeout."));
    } else if outcome.state == DapSessionStatus::Stopped {
        lines.push(format!(
            "{verb} stopped (reason={}).",
            outcome.snapshot.stop_reason.as_deref().unwrap_or("unknown")
        ));
    } else if outcome.state == DapSessionStatus::Terminated {
        lines.push(format!(
            "Program terminated{}.",
            outcome
                .snapshot
                .exit_code
                .map_or_default(|code| format!(" with exit code {code}"))
        ));
    }
    lines.join("\n")
}

#[async_trait]
impl Tool for DapTool {
    #[expect(
        clippy::expect_used,
        reason = "the resource handle ids are non-empty compile-time constants"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let adapter_handle =
            ResourceHandleId::new(DAP_ADAPTER_PROGRAM_HANDLE).expect("static handle valid");
        let debug_ctrl_handle =
            ResourceHandleId::new(DEBUG_CONTROL_HANDLE).expect("static handle valid");
        let root_handle =
            ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle valid");

        ToolDescriptor {
            tool_id: DAP_TOOL_ID.to_owned(),
            description: "Debug workspace programs over the Debug Adapter Protocol (DAP). Read-only inspection actions (`sessions`, `threads`, `stack_trace`, `scopes`, `variables`, `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`, `evaluate(watch)`) run under `SchedulingClass::Read` / `ApprovalSeverity::Low`, while execution and mutating actions (`launch`, `attach` [Critical], `set_breakpoint`, `remove_breakpoint`, `set_instruction_breakpoint`, `continue`, `step_*`, `pause`, `evaluate(repl)`, `disconnect`, `terminate`) require `DebugControl` / `ProcessSpawn` authority."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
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
                            "launch",
                            "attach",
                            "set_breakpoint",
                            "remove_breakpoint",
                            "set_instruction_breakpoint",
                            "continue",
                            "step_over",
                            "step_in",
                            "step_out",
                            "pause",
                            "evaluate",
                            "write_memory",
                            "custom_request",
                            "disconnect",
                            "terminate"
                        ],
                        "description": "DAP debug action to execute."
                    },
                    "session_id": { "type": "string" },
                    "adapter": { "type": "string" },
                    "program": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string" },
                    "stop_on_entry": { "type": "boolean" },
                    "file": { "type": "string" },
                    "line": { "type": "integer", "minimum": 1 },
                    "condition": { "type": "string" },
                    "hit_condition": { "type": "string" },
                    "instruction_reference": { "type": "string" },
                    "offset": { "type": "integer" },
                    "instruction_offset": { "type": "integer" },
                    "instruction_count": { "type": "integer", "minimum": 1 },
                    "resolve_symbols": { "type": "boolean" },
                    "memory_reference": { "type": "string" },
                    "count": { "type": "integer", "minimum": 1 },
                    "data": { "type": "string" },
                    "expression": { "type": "string" },
                    "context": {
                        "type": "string",
                        "enum": ["watch", "repl", "hover", "variables", "clipboard"]
                    },
                    "thread_id": { "type": "integer", "minimum": 1 },
                    "frame_id": { "type": "integer", "minimum": 0 },
                    "scope_id": { "type": "integer", "minimum": 0 },
                    "variable_ref": { "type": "integer", "minimum": 0 },
                    "levels": { "type": "integer", "minimum": 1 },
                    "pid": { "type": "integer", "minimum": 1 },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "host": { "type": "string" },
                    "start_module": { "type": "integer", "minimum": 0 },
                    "module_count": { "type": "integer", "minimum": 1 },
                    "command": { "type": "string" },
                    "arguments": { "type": "object" },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "required": ["action"]
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![adapter_handle, debug_ctrl_handle],
                    allow_network: false,
                },
                CapabilitySpec::FsRead {
                    root_handle,
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
            ],
        }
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

        let input: DapToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid debug tool arguments: {error}"))
            })?;

        let eval_ctx = if input.action == DebugAction::Evaluate {
            Some(
                DapEvaluateContext::parse_opt(input.context.as_deref())
                    .map_err(SdkError::InvalidArgument)?,
            )
        } else {
            None
        };

        // 1. Classify action (`Read`/`Low` vs `Exec`/`High` or `Critical`) & enforce kernel capabilities!
        let classification = classify_debug_action(input.action, eval_ctx);
        let principal_opt = self.authorize_action(&invocation, &classification)?;

        let mgr = self.get_or_init_manager().await?;
        let caller = invocation.session_id;
        let dap_sid = input.session_id.as_deref();
        let wait_timeout = input.timeout_ms.map_or(self.config.request_timeout, |ms| {
            Duration::from_millis(ms.max(1))
        });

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

        match input.action {
            DebugAction::Launch => {
                let program = input.program.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`program` is required for `launch`".to_owned())
                })?;
                let adapter_bin = self.config.adapter_program.clone().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "no DAP adapter binary configured (`--adapter-bin`)".to_owned(),
                    )
                })?;
                let adapter_name = input
                    .adapter
                    .clone()
                    .unwrap_or_else(|| self.config.default_adapter_name.clone());

                let snapshot = mgr
                    .launch(
                        caller,
                        DapLaunchRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name,
                            adapter_program: adapter_bin,
                            adapter_args: self.config.adapter_args.clone(),
                            program: program.to_owned(),
                            program_args: input.args.unwrap_or_default(),
                            cwd: input.cwd,
                            stop_on_entry: input.stop_on_entry.unwrap_or(false),
                            accepts_directory_program: self.config.accepts_directory_program,
                            principal: principal_opt,
                        },
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Attach => {
                let adapter_bin = self.config.adapter_program.clone().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "no DAP adapter binary configured (`--adapter-bin`)".to_owned(),
                    )
                })?;
                let adapter_name = input
                    .adapter
                    .clone()
                    .unwrap_or_else(|| self.config.default_adapter_name.clone());

                let snapshot = mgr
                    .attach(
                        caller,
                        DapAttachRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name,
                            adapter_program: adapter_bin,
                            adapter_args: self.config.adapter_args.clone(),
                            pid: input.pid,
                            host: input.host,
                            port: input.port,
                            cwd: input.cwd,
                            principal: principal_opt,
                        },
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::SetBreakpoint => {
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let (snapshot, source_path, breakpoints) = mgr
                    .set_breakpoint(
                        caller,
                        dap_sid,
                        file,
                        line,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let lines: Vec<String> =
                    std::iter::once(format!("Breakpoints for {}:", source_path.display()))
                        .chain(breakpoints.iter().map(|bp| {
                            format!(
                                "- line {}: {}",
                                bp.line,
                                if bp.verified { "verified" } else { "pending" }
                            )
                        }))
                        .collect();
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "breakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::RemoveBreakpoint => {
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let (snapshot, source_path, breakpoints) =
                    mgr.remove_breakpoint(caller, dap_sid, file, line).await?;
                let text = format!(
                    "Breakpoints remaining for {}: {}",
                    source_path.display(),
                    breakpoints.len()
                );
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "breakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::SetInstructionBreakpoint => {
                let iref = input.instruction_reference.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_instruction_breakpoint` requires `instruction_reference`".to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) = mgr
                    .set_instruction_breakpoint(
                        caller,
                        dap_sid,
                        iref,
                        input.offset,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let text = format!("Set {} instruction breakpoint(s).", breakpoints.len());
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "instructionBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::Continue => {
                let outcome = mgr
                    .continue_exec(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Continue");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepOver => {
                let outcome = mgr
                    .step_over(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step over");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepIn => {
                let outcome = mgr
                    .step_in(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step in");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepOut => {
                let outcome = mgr
                    .step_out(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step out");
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::Pause => {
                let snapshot = mgr
                    .pause(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let mut lines = format_summary_lines(&snapshot);
                lines.push("Program paused.".to_owned());
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Threads => {
                let (snapshot, threads) = mgr.threads(caller, dap_sid).await?;
                let mut lines = vec!["Threads:".to_owned()];
                if threads.is_empty() {
                    lines.push("(none)".to_owned());
                } else {
                    for thread in &threads {
                        lines.push(format!("- {}: {}", thread.id, thread.name));
                    }
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "threads": threads,
                    }),
                ))
            }

            DebugAction::StackTrace => {
                let (snapshot, frames) = mgr
                    .stack_trace(caller, dap_sid, input.thread_id, input.levels)
                    .await?;
                let mut lines = vec!["Stack trace:".to_owned()];
                if frames.is_empty() {
                    lines.push("(empty)".to_owned());
                } else {
                    for frame in &frames {
                        let loc = frame
                            .source
                            .as_ref()
                            .and_then(|source| source.path.as_deref().or(source.name.as_deref()))
                            .unwrap_or("<unknown>");
                        lines.push(format!(
                            "- #{} {} @ {}:{}:{}",
                            frame.id, frame.name, loc, frame.line, frame.column
                        ));
                    }
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "stackFrames": frames,
                    }),
                ))
            }

            DebugAction::Scopes => {
                let frame_id = input.frame_id.unwrap_or(100);
                let (snapshot, scopes) = mgr.scopes(caller, dap_sid, frame_id).await?;
                let mut lines = vec!["Scopes:".to_owned()];
                for scope in &scopes {
                    lines.push(format!(
                        "- {}: ref={}, expensive={}",
                        scope.name, scope.variables_reference, scope.expensive
                    ));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "scopes": scopes,
                    }),
                ))
            }

            DebugAction::Variables => {
                let var_ref = input.variable_ref.or(input.scope_id).ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`variables` requires `variable_ref` or `scope_id`".to_owned(),
                    )
                })?;
                let (snapshot, variables) = mgr.variables(caller, dap_sid, var_ref).await?;
                let mut lines = vec!["Variables:".to_owned()];
                for variable in &variables {
                    lines.push(format!(
                        "- {} = {}{}",
                        variable.name,
                        variable.value,
                        variable
                            .r#type
                            .as_ref()
                            .map_or_default(|ty| format!(" ({ty})"))
                    ));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "variables": variables,
                    }),
                ))
            }

            DebugAction::Evaluate => {
                let expr = input.expression.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`evaluate` requires `expression`".to_owned())
                })?;
                let ctx_mode = eval_ctx.unwrap_or(DapEvaluateContext::Repl);
                let (snapshot, evaluation) = mgr
                    .evaluate(caller, dap_sid, expr, ctx_mode, input.frame_id)
                    .await?;
                let mut lines = vec![format!("Result: {}", evaluation.result)];
                if let Some(ref ty) = evaluation.r#type {
                    lines.push(format!("Type: {ty}"));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "context": ctx_mode.as_str(),
                        "evaluation": evaluation,
                    }),
                ))
            }

            DebugAction::Disassemble => {
                let mem_ref = input.memory_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`disassemble` requires `memory_reference`".to_owned(),
                    )
                })?;
                let count = input.instruction_count.unwrap_or(16);
                let (snapshot, instructions) = mgr
                    .disassemble(
                        caller,
                        dap_sid,
                        mem_ref,
                        count,
                        input.offset,
                        input.instruction_offset,
                        input.resolve_symbols,
                    )
                    .await?;
                let mut lines = vec!["Disassembly:".to_owned()];
                for ins in &instructions {
                    lines.push(format!("{}  {}", ins.address, ins.instruction));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "disassembly": instructions,
                    }),
                ))
            }

            DebugAction::ReadMemory => {
                let mem_ref = input.memory_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`read_memory` requires `memory_reference`".to_owned(),
                    )
                })?;
                let count = input.count.ok_or_else(|| {
                    DapError::InvalidArgument("`read_memory` requires `count`".to_owned())
                })?;
                let (snapshot, mem) = mgr
                    .read_memory(caller, dap_sid, mem_ref, count, input.offset)
                    .await?;
                let decoded_len = mem
                    .data
                    .as_deref()
                    .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                    .map_or(0, |bytes| bytes.len());
                let text = format!(
                    "Memory at {}: {} readable byte(s)",
                    mem.address, decoded_len
                );
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "memoryAddress": mem.address,
                        "memoryData": mem.data,
                        "unreadableBytes": mem.unreadable_bytes,
                    }),
                ))
            }

            DebugAction::LoadedSources => {
                let (snapshot, sources) = mgr.loaded_sources(caller, dap_sid).await?;
                let mut lines = vec!["Loaded sources:".to_owned()];
                for source in &sources {
                    lines.push(format!(
                        "- {}",
                        source
                            .path
                            .as_deref()
                            .or(source.name.as_deref())
                            .unwrap_or("<unknown>")
                    ));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "sources": sources,
                    }),
                ))
            }

            DebugAction::Modules => {
                let (snapshot, modules) = mgr
                    .modules(caller, dap_sid, input.start_module, input.module_count)
                    .await?;
                let mut lines = vec!["Modules:".to_owned()];
                for module in &modules {
                    lines.push(format!("- {}: {}", module.id, module.name));
                }
                Ok(build_dap_output(
                    lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "modules": modules,
                    }),
                ))
            }

            DebugAction::Output => {
                let (snapshot, output, truncated) = mgr.output(caller, dap_sid).await?;
                let text = if output.is_empty() {
                    "(no output captured)".to_owned()
                } else {
                    output.clone()
                };
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "output": output,
                        "truncated": truncated,
                    }),
                ))
            }

            DebugAction::Sessions => {
                let sessions = mgr.list_sessions(caller).await;
                let text = if sessions.is_empty() {
                    "No debug sessions.".to_owned()
                } else {
                    sessions
                        .iter()
                        .map(|summary| {
                            format!(
                                "{}: {} (adapter={})",
                                summary.session_id,
                                summary.status.as_str(),
                                summary.adapter
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({ "sessions": sessions }),
                ))
            }

            DebugAction::Disconnect => {
                let snapshot = mgr.disconnect(caller, dap_sid, true).await?;
                let text = format!("Disconnected debug session `{}`.", snapshot.session_id);
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Terminate => {
                let snapshot = mgr.terminate(caller, dap_sid).await?;
                let text = match snapshot {
                    Some(ref summary) => {
                        format!("Terminated debug session `{}`.", summary.session_id)
                    }
                    None => "No debug session to terminate.".to_owned(),
                };
                Ok(build_dap_output(
                    text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::WriteMemory | DebugAction::CustomRequest => {
                // Handled explicitly if adapter supports custom/write_memory requests; reject missing args cleanly.
                let _ = (input.data, input.command, input.arguments);
                Err(SdkError::InvalidArgument(format!(
                    "action `{}` requires explicit adapter capability negotiation",
                    input.action.as_str()
                )))
            }
        }
    }
}

fn build_dap_output(
    text: String,
    classification: &DebugActionClassification,
    mut payload: Value,
) -> ToolOutput {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_owned(), json!(classification.action.as_str()));
        obj.insert("read_only".to_owned(), json!(classification.is_read_only));
        obj.insert(
            "scheduling_class".to_owned(),
            json!(classification.scheduling_class),
        );
        obj.insert(
            "approval_severity".to_owned(),
            json!(classification.approval_severity),
        );
    }
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: payload,
        is_error: false,
        artifacts: Vec::new(),
    }
}
