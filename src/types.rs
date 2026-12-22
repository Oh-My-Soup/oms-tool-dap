//! DAP domain DTOs, session summaries, and bounded output/event ring buffers
//! (faithful to upstream `oh-my-soup/packages/coding-agent/src/dap/types.ts` & `session.ts`).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default bounded output ring buffer capacity per DAP session (128 KiB, matching upstream).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 128 * 1024;

/// Default bounded event history capacity per DAP session.
pub const DEFAULT_MAX_BUFFERED_EVENTS: usize = 256;

/// Lifecycle state of a managed DAP debug session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DapSessionStatus {
    Launching,
    Configuring,
    Stopped,
    Running,
    Terminated,
}

impl DapSessionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launching => "launching",
            Self::Configuring => "configuring",
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Terminated => "terminated",
        }
    }
}

/// Negotiated adapter capability flags returned by DAP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors an independent capability of the DAP `initialize` response"
)]
pub struct DapCapabilities {
    #[serde(default)]
    pub supports_configuration_done_request: bool,
    #[serde(default)]
    pub supports_function_breakpoints: bool,
    #[serde(default)]
    pub supports_conditional_breakpoints: bool,
    #[serde(default)]
    pub supports_terminate_request: bool,
    #[serde(default)]
    pub supports_evaluate_for_hovers: bool,
    #[serde(default)]
    pub supports_disassemble_request: bool,
    #[serde(default)]
    pub supports_read_memory_request: bool,
    #[serde(default)]
    pub supports_write_memory_request: bool,
    #[serde(default)]
    pub supports_modules_request: bool,
    #[serde(default)]
    pub supports_loaded_sources_request: bool,
    #[serde(default)]
    pub supports_instruction_breakpoints: bool,
    #[serde(default)]
    pub supports_data_breakpoints: bool,
}

/// DAP `Source` descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reference: Option<u64>,
}

/// Outbound DAP `SourceBreakpoint` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapSourceBreakpoint {
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_condition: Option<String>,
}

/// Verified or pending source breakpoint record tracked by a DAP session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapBreakpointRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub verified: bool,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Outbound & tracked instruction breakpoint record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapInstructionBreakpointRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub verified: bool,
    pub instruction_reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// DAP `Thread`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapThread {
    pub id: u64,
    pub name: String,
}

/// DAP `StackFrame`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapStackFrame {
    pub id: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<DapSource>,
    pub line: u32,
    pub column: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_pointer_reference: Option<String>,
}

/// DAP `Scope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapScope {
    pub name: String,
    pub variables_reference: u64,
    #[serde(default)]
    pub expensive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presentation_hint: Option<String>,
}

/// DAP `Variable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapVariable {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub variables_reference: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_reference: Option<String>,
}

/// DAP `evaluate` context (`repl` requires exec authority; `watch`/`hover` are read-only inspection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DapEvaluateContext {
    #[default]
    Repl,
    Watch,
    Hover,
    Variables,
    Clipboard,
}

impl DapEvaluateContext {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repl => "repl",
            Self::Watch => "watch",
            Self::Hover => "hover",
            Self::Variables => "variables",
            Self::Clipboard => "clipboard",
        }
    }

    /// Parse context string (defaults to [`Self::Repl`] when omitted, matching upstream `debug.ts`).
    pub fn parse_opt(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Ok(Self::Repl),
            Some(value) if value.eq_ignore_ascii_case("repl") => Ok(Self::Repl),
            Some(value) if value.eq_ignore_ascii_case("watch") => Ok(Self::Watch),
            Some(value) if value.eq_ignore_ascii_case("hover") => Ok(Self::Hover),
            Some(value) if value.eq_ignore_ascii_case("variables") => Ok(Self::Variables),
            Some(value) if value.eq_ignore_ascii_case("clipboard") => Ok(Self::Clipboard),
            Some(other) => Err(format!(
                "invalid evaluate context `{other}` (expected watch | repl | hover | variables | clipboard)"
            )),
        }
    }

    /// Returns `true` iff this evaluation context mutates/executes arbitrary commands (`repl`).
    pub const fn requires_exec_authority(self) -> bool {
        matches!(self, Self::Repl)
    }
}

/// DAP `evaluate` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapEvaluateResponse {
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default)]
    pub variables_reference: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_reference: Option<String>,
}

/// DAP `DisassembledInstruction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapDisassembledInstruction {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_bytes: Option<String>,
    pub instruction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// DAP `readMemory` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapReadMemoryResponse {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// DAP `Module`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapModule {
    pub id: Value,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_range: Option<String>,
}

/// Snapshot summary of a managed DAP session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapSessionSummary {
    pub session_id: String,
    pub adapter: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub status: DapSessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_description: Option<String>,
    #[serde(default)]
    pub hit_breakpoint_ids: Vec<u64>,
    pub breakpoint_files: usize,
    pub breakpoint_count: usize,
    pub instruction_breakpoint_count: usize,
    pub output_bytes: u64,
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
}

/// Outcome of an execution-resuming action (`continue`, `step_over`, `step_in`, `step_out`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapContinueOutcome {
    pub snapshot: DapSessionSummary,
    pub state: DapSessionStatus,
    pub timed_out: bool,
}

/// Buffered DAP event captured from the adapter stream (`initialized`, `stopped`, `output`,
/// `terminated`, `breakpoint`, `exited`, `continued`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DapBufferedEvent {
    pub seq: u64,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

/// Bounded FIFO output ring buffer trimming oldest chunks when `buffered_bytes > max_bytes`
/// (matching upstream `DapSession.outputChunks` / `MAX_OUTPUT_BYTES`).
#[derive(Debug, Clone)]
pub struct BoundedOutputRing {
    max_bytes: usize,
    chunks: VecDeque<String>,
    buffered_bytes: usize,
    cumulative_bytes: u64,
    truncated: bool,
}

impl BoundedOutputRing {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(16),
            chunks: VecDeque::new(),
            buffered_bytes: 0,
            cumulative_bytes: 0,
            truncated: false,
        }
    }

    pub fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.cumulative_bytes = self.cumulative_bytes.saturating_add(text.len() as u64);

        if text.len() >= self.max_bytes {
            self.chunks.clear();
            // Keep the valid UTF-8 suffix of at most `max_bytes`.
            let mut start = text.len() - self.max_bytes;
            while !text.is_char_boundary(start) {
                start += 1;
            }
            #[expect(
                clippy::string_slice,
                reason = "`start` was advanced to a char boundary no greater than `text.len()`"
            )]
            let suffix = &text[start..];
            self.buffered_bytes = suffix.len();
            if !suffix.is_empty() {
                self.chunks.push_back(suffix.to_owned());
            }
            self.truncated = true;
            return;
        }

        while self.buffered_bytes + text.len() > self.max_bytes {
            if let Some(front) = self.chunks.pop_front() {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(front.len());
                self.truncated = true;
            } else {
                break;
            }
        }

        self.buffered_bytes += text.len();
        self.chunks.push_back(text.to_owned());
    }

    pub fn snapshot_text(&self) -> String {
        let mut out = String::with_capacity(self.buffered_bytes);
        for chunk in &self.chunks {
            out.push_str(chunk);
        }
        out
    }

    pub const fn cumulative_bytes(&self) -> u64 {
        self.cumulative_bytes
    }

    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}
