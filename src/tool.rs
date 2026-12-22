//! Slot 3 `DapTool` (`oms_sdk::Tool`) exposing the Debug Adapter Protocol session manager
//! with pre-execution action classification (`DEBUG_READONLY_ACTIONS` vs `Exec` / `Critical`),
//! `oms-kernel` capability admission, fail-closed workspace path containment, and structured
//! output rendering (faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/debug.ts`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use base64::Engine as _;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ConflictFootprint, ContentBlock,
    FsConstraints, HOST_FILESYSTEM_HANDLE, MountMode, NetworkProtocol, RedirectPolicy,
    RelativeResourcePath, ResourceHandleId, SchedulingClass, SessionId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext, sanitize_terminal_text};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::{
    client::{DEFAULT_DAP_REQUEST_TIMEOUT, DapClientConfig},
    error::DapError,
    framing::DEFAULT_MAX_FRAME_BYTES,
    policy::{
        DAP_ADAPTER_PROGRAM_HANDLE, DEBUG_CONTROL_HANDLE, DapAdapterPrincipal, DapWorkspaceRoot,
        DebugAction, DebugActionClassification, WORKSPACE_ROOT_HANDLE,
        authorize_debug_action_from_specs, authorize_debug_action_with_kernel,
        classify_debug_action,
    },
    session::{
        AdapterRuntime, DapAttachRequest, DapExecutionMode, DapLaunchRequest, DapSessionManager,
    },
    types::{
        DEFAULT_MAX_OUTPUT_BYTES, DapContinueOutcome, DapEvaluateContext, DapSessionStatus,
        DapSessionSummary,
    },
};

/// Canonical tool identifier advertised by [`DapTool`].
pub const DAP_TOOL_ID: &str = "debug";

/// A debug adapter that `launch` and `attach` can choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugAdapter {
    pub name: String,
    /// Absolute path of the executable.
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Languages (`python`, `go`) or file extensions of the programs it is for. Empty for all that
    /// no other adapter names.
    pub languages: Vec<String>,
    pub execution_mode: DapExecutionMode,
    /// Environment of the adapter. `None` for a minimal one without the user's `HOME` and `PATH`.
    pub env: Option<Vec<(String, String)>>,
}

impl DebugAdapter {
    fn handles(&self, program: &str) -> bool {
        let Some(extension) = Path::new(program).extension().and_then(|ext| ext.to_str()) else {
            return false;
        };
        let language = match extension {
            "py" => "python",
            "js" | "mjs" | "cjs" => "javascript",
            "ts" | "mts" | "cts" => "typescript",
            "rb" => "ruby",
            "cs" => "csharp",
            "sh" | "bash" => "shellscript",
            other => other,
        };
        self.languages
            .iter()
            .any(|name| name.eq_ignore_ascii_case(language) || name.eq_ignore_ascii_case(extension))
    }
}

/// Configuration for [`DapTool`].
#[derive(Debug, Clone)]
pub struct DapToolConfig {
    /// Authorized workspace root directory.
    pub workspace_dir: PathBuf,
    /// Configured debug adapter executable path (e.g. `lldb-dap`, `gdb`, `oms_mock_dap_adapter`).
    pub adapter_program: Option<PathBuf>,
    /// Default arguments passed to the debug adapter executable.
    pub adapter_args: Vec<String>,
    /// Adapters that a call can choose by name. `adapter_program` is used for all other names.
    pub adapters: Vec<DebugAdapter>,
    /// Default logical adapter name reported in session summaries.
    pub default_adapter_name: String,
    /// Per-request DAP command timeout.
    pub request_timeout: Duration,
    /// Maximum DAP `Content-Length` frame bytes (checked pre-allocation).
    pub max_frame_bytes: usize,
    /// Bounded output ring buffer bytes per session.
    pub max_output_bytes: usize,
    /// Subprocess execution mode (`OsConfined` by default).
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
            adapters: Vec::new(),
            default_adapter_name: "dap-adapter".to_owned(),
            request_timeout: DEFAULT_DAP_REQUEST_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            execution_mode: DapExecutionMode::default(),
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

    /// Add an adapter that a call can choose.
    pub fn with_adapter(mut self, adapter: DebugAdapter) -> Self {
        self.adapters.push(adapter);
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

    /// Configure the confinement mode of `adapter_program` (`OsConfined` by default,
    /// `CleanEnvProcess` to start the adapter unconfined).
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

impl DapToolInput {
    fn parse(arguments: &Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid debug tool arguments: {error}"))
        })
    }

    fn classify(&self) -> Result<DebugActionClassification, SdkError> {
        let context = if self.action == DebugAction::Evaluate {
            Some(
                DapEvaluateContext::parse_opt(self.context.as_deref())
                    .map_err(SdkError::InvalidArgument)?,
            )
        } else {
            None
        };
        Ok(classify_debug_action(self.action, context))
    }
}

/// The authority that debug adapters run under, by OMS session.
#[derive(Default)]
struct AdapterAuthority {
    /// All adapters of a session share its principal, so one revocation reaches every one.
    principals: BTreeMap<SessionId, Arc<DapAdapterPrincipal>>,
    /// Sessions whose authority was revoked. They never get an adapter again.
    revoked: BTreeSet<SessionId>,
}

/// Slot 3 DAP debug tool (`oms_sdk::Tool`).
pub struct DapTool {
    config: DapToolConfig,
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
            config,
            manager: Mutex::new(manager),
            authority: Mutex::default(),
        }
    }

    /// Construct a [`DapTool`] sharing a pre-existing [`DapSessionManager`].
    pub fn with_session_manager(config: DapToolConfig, manager: Arc<DapSessionManager>) -> Self {
        Self::with_manager(config, Some(manager))
    }

    /// The adapter that a `launch` or `attach` names, or else the one for the language of its
    /// program, or else one for all languages.
    fn select_adapter(&self, input: &DapToolInput) -> Result<DebugAdapter, DapError> {
        let adapters = &self.config.adapters;
        let chosen = match input.adapter.as_deref() {
            Some(name) => adapters
                .iter()
                .find(|adapter| adapter.name.eq_ignore_ascii_case(name)),
            None => input
                .program
                .as_deref()
                .and_then(|program| adapters.iter().find(|adapter| adapter.handles(program)))
                .or_else(|| adapters.iter().find(|adapter| adapter.languages.is_empty())),
        };
        if let Some(adapter) = chosen {
            return Ok(adapter.clone());
        }
        if let Some(program) = &self.config.adapter_program {
            return Ok(DebugAdapter {
                name: input
                    .adapter
                    .clone()
                    .unwrap_or_else(|| self.config.default_adapter_name.clone()),
                program: program.clone(),
                args: self.config.adapter_args.clone(),
                languages: Vec::new(),
                execution_mode: self.config.execution_mode,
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
    /// is asked, because the sandbox there cannot give a program access to the workspace.
    fn adapter_to_start(&self, input: &DapToolInput) -> Result<DebugAdapter, DapError> {
        let adapter = self.select_adapter(input)?;
        if cfg!(windows) && adapter.execution_mode == DapExecutionMode::OsConfined {
            return Err(DapError::CapabilityDenied {
                action: "spawn_dap_adapter".to_owned(),
                reason: "Windows cannot run a debug adapter in a sandbox. Only the user can start this one without it, with `confined = false` for the adapter in the user config.toml, or with `--unconfined` for the standalone program".to_owned(),
            });
        }
        Ok(adapter)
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

    fn adapter_names(&self) -> String {
        self.config
            .adapters
            .iter()
            .map(|adapter| adapter.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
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
        let principal = {
            let mut authority = self.authority.lock().await;
            authority.revoked.insert(session_id);
            authority.principals.get(&session_id).cloned()
        };
        match principal {
            Some(principal) => principal.revoke_parent().await,
            None => Ok(Vec::new()),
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

    /// Check that `invocation` may perform the action. Returns the principal of its session if the
    /// action starts an adapter.
    async fn authorize_action(
        &self,
        invocation: &ToolInvocation,
        classification: &DebugActionClassification,
    ) -> Result<Option<Arc<DapAdapterPrincipal>>, DapError> {
        let mut authority = self.authority.lock().await;
        if authority.revoked.contains(&invocation.session_id) {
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

        if !matches!(
            classification.action,
            DebugAction::Launch | DebugAction::Attach
        ) {
            return Ok(None);
        }
        if let Some(principal) = authority.principals.get(&invocation.session_id) {
            return Ok(Some(Arc::clone(principal)));
        }

        let parent_caps = self.config.parent_capabilities.unwrap_or_else(|| {
            let mut parent_flags = CapFlags::empty();
            parent_flags.fs_read = true;
            parent_flags.process_spawn = true;
            parent_flags.delegate = true;
            CapabilitySet {
                flags: parent_flags,
                resource_scope: self.config.workspace_scope,
                secret_scope: ResourceScope::Empty,
            }
        });
        let auth_domain =
            AuthorizationDomain::new(format!("oms-tool-dap-s{}", invocation.session_id.as_u64()))
                .map_err(|error| DapError::InvalidArgument(error.to_string()))?;
        let principal = Arc::new(DapAdapterPrincipal::attenuate(
            &self.config.default_adapter_name,
            invocation.session_id,
            auth_domain,
            parent_caps,
            classification.required_kernel_capability_set(self.config.workspace_scope),
        )?);
        authority
            .principals
            .insert(invocation.session_id, Arc::clone(&principal));
        Ok(Some(principal))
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

/// Refuse to run code in an adapter without a sandbox if the user did not see that when the call
/// was approved, for example because the session started after that. An empty list comes from a
/// caller that does not check capabilities.
fn check_full_access_granted(
    action: DebugAction,
    granted: &[CapabilitySpec],
) -> Result<(), DapError> {
    let is_granted = granted.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::FsWrite { root_handle, .. }
                if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
        )
    });
    if granted.is_empty() || is_granted {
        return Ok(());
    }
    Err(DapError::CapabilityDenied {
        action: action.as_str().to_owned(),
        reason: "the adapter of this debug session is not sandboxed, and the call was approved without that notice. Repeat the call to ask again".to_owned(),
    })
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

#[expect(
    clippy::expect_used,
    reason = "the resource handle ids are non-empty compile-time constants"
)]
fn static_handle(id: &str) -> ResourceHandleId {
    ResourceHandleId::new(id).expect("static handle valid")
}

#[async_trait]
impl Tool for DapTool {
    fn descriptor(&self) -> ToolDescriptor {
        let adapter_handle = static_handle(DAP_ADAPTER_PROGRAM_HANDLE);
        let debug_ctrl_handle = static_handle(DEBUG_CONTROL_HANDLE);
        let root_handle = static_handle(WORKSPACE_ROOT_HANDLE);

        let mut description = "Debug workspace programs over the Debug Adapter Protocol (DAP). Read-only inspection actions (`sessions`, `threads`, `stack_trace`, `scopes`, `variables`, `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`, `evaluate(watch)`) run under `SchedulingClass::Read` / `ApprovalSeverity::Low`, while execution and mutating actions (`launch`, `attach` [Critical], `set_breakpoint`, `remove_breakpoint`, `set_instruction_breakpoint`, `continue`, `step_*`, `pause`, `evaluate(repl)`, `disconnect`, `terminate`) require `DebugControl` / `ProcessSpawn` authority.".to_owned();
        if !self.config.adapters.is_empty() {
            description.push_str(" Configured adapters: ");
            description.push_str(&self.adapter_names());
            description.push('.');
        }
        let unconfined: Vec<&str> = self
            .config
            .adapters
            .iter()
            .filter(|adapter| adapter.execution_mode == DapExecutionMode::CleanEnvProcess)
            .map(|adapter| adapter.name.as_str())
            .collect();
        if self.config.execution_mode == DapExecutionMode::CleanEnvProcess || !unconfined.is_empty()
        {
            description.push_str(
                " The adapter and the debugged program are not sandboxed: they have the full access of the user.",
            );
            if !unconfined.is_empty() {
                description.push_str(" This applies to: ");
                description.push_str(&unconfined.join(", "));
                description.push('.');
            }
        }

        ToolDescriptor {
            tool_id: DAP_TOOL_ID.to_owned(),
            description,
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
                    "adapter": {
                        "type": "string",
                        "description": "Name of the debug adapter for `launch` or `attach`. By default chosen from the file extension of `program`."
                    },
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
        let has_full_access = match input.action {
            DebugAction::Launch | DebugAction::Attach => {
                self.adapter_to_start(&input)?.execution_mode == DapExecutionMode::CleanEnvProcess
            }
            action => {
                action.can_run_code()
                    && self.may_reach_unconfined_adapter(input.session_id.as_deref())
            }
        };
        if has_full_access {
            capabilities.retain(|spec| !matches!(spec, CapabilitySpec::ProcessSpawn { .. }));
            capabilities.extend(full_access_capabilities());
        }
        if let (DebugAction::Attach, Some(port)) = (input.action, input.port) {
            let host = input.host.as_deref().unwrap_or("127.0.0.1");
            capabilities.push(CapabilitySpec::NetworkConnect {
                origin: if host.contains(':') && !host.starts_with('[') {
                    format!("tcp://[{host}]:{port}")
                } else {
                    format!("tcp://{host}:{port}")
                },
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

        // 1. Classify action (`Read`/`Low` vs `Exec`/`High` or `Critical`) & enforce kernel capabilities!
        let classification = input.classify()?;
        let principal_opt = self.authorize_action(&invocation, &classification).await?;

        let mgr = self.get_or_init_manager().await?;
        let caller = invocation.session_id;
        let checked_target;
        let mut dap_sid = input.session_id.as_deref();
        if input.action.can_run_code() {
            let (target, is_unconfined) = mgr.call_target(caller, dap_sid).await?;
            if is_unconfined {
                check_full_access_granted(input.action, &invocation.granted_capabilities)?;
            }
            // The call must not reach another session than the checked one.
            checked_target = target;
            dap_sid = Some(&checked_target);
        }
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
                let adapter = self.adapter_to_start(&input)?;

                let snapshot = mgr
                    .launch(
                        caller,
                        DapLaunchRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name: adapter.name,
                            adapter_program: adapter.program,
                            adapter_args: adapter.args,
                            program: program.to_owned(),
                            program_args: input.args.unwrap_or_default(),
                            cwd: input.cwd,
                            stop_on_entry: input.stop_on_entry.unwrap_or(false),
                            accepts_directory_program: self.config.accepts_directory_program,
                            principal: principal_opt,
                            runtime: Some(AdapterRuntime {
                                execution_mode: adapter.execution_mode,
                                env: adapter.env,
                            }),
                        },
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Attach => {
                let adapter = self.adapter_to_start(&input)?;

                let snapshot = mgr
                    .attach(
                        caller,
                        DapAttachRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name: adapter.name,
                            adapter_program: adapter.program,
                            adapter_args: adapter.args,
                            pid: input.pid,
                            host: input.host,
                            port: input.port,
                            cwd: input.cwd,
                            principal: principal_opt,
                            runtime: Some(AdapterRuntime {
                                execution_mode: adapter.execution_mode,
                                env: adapter.env,
                            }),
                        },
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    &text,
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
                    &lines.join("\n"),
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
                    &text,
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
                    &text,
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
                    &text,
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
                    &text,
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
                    &text,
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
                    &text,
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
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                let ctx_mode = classification
                    .evaluate_context
                    .unwrap_or(DapEvaluateContext::Repl);
                let (snapshot, evaluation) = mgr
                    .evaluate(caller, dap_sid, expr, ctx_mode, input.frame_id)
                    .await?;
                let mut lines = vec![format!("Result: {}", evaluation.result)];
                if let Some(ref ty) = evaluation.r#type {
                    lines.push(format!("Type: {ty}"));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                    &text,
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
                    &lines.join("\n"),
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
                    &lines.join("\n"),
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
                    &text,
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
                    &text,
                    &classification,
                    json!({ "sessions": sessions }),
                ))
            }

            DebugAction::Disconnect => {
                let snapshot = mgr.disconnect(caller, dap_sid, true).await?;
                let text = format!("Disconnected debug session `{}`.", snapshot.session_id);
                Ok(build_dap_output(
                    &text,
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
                    &text,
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

/// Remove terminal control sequences from every string in `value`.
fn sanitize_strings(value: &mut Value) {
    match value {
        Value::String(text) => *text = sanitize_terminal_text(text),
        Value::Array(items) => items.iter_mut().for_each(sanitize_strings),
        Value::Object(fields) => fields.values_mut().for_each(sanitize_strings),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Build the result of an action. The adapter and the debugged program choose most of its text, so
/// terminal control sequences are removed from all of it.
fn build_dap_output(
    text: &str,
    classification: &DebugActionClassification,
    mut payload: Value,
) -> ToolOutput {
    let text = sanitize_terminal_text(text);
    sanitize_strings(&mut payload);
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
