//! Configuration of the debug tool and its adapters.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use oms_kernel::{AuthorityLayers, CapabilitySet, ResourceScope};

use crate::{
    client::DEFAULT_DAP_REQUEST_TIMEOUT, framing::DEFAULT_MAX_FRAME_BYTES,
    session::DapExecutionMode, types::DEFAULT_MAX_OUTPUT_BYTES,
};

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
    pub(super) fn handles(&self, program: &str) -> bool {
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

/// Configuration for [`DapTool`](super::DapTool).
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
