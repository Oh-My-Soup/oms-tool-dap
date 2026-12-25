//! DAP domain DTOs, session summaries, and bounded output/event ring buffers
//! (faithful to upstream `oh-my-soup/packages/coding-agent/src/dap/types.ts` & `session.ts`).

use std::{collections::VecDeque, path::PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::DapError;

/// Default bounded output ring buffer capacity per DAP session (128 KiB, matching upstream).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 128 * 1024;

/// Default bounded event history capacity per DAP session.
pub const DEFAULT_MAX_BUFFERED_EVENTS: usize = 256;

/// Maximum decoded byte payload accepted by `write_memory` (64 KiB).
pub const MAX_WRITE_MEMORY_BYTES: usize = 64 * 1024;

/// Maximum command name length for `custom_request`.
pub const MAX_CUSTOM_REQUEST_COMMAND_LEN: usize = 128;

/// Maximum serialized JSON byte size for `custom_request` arguments (64 KiB).
pub const MAX_CUSTOM_REQUEST_ARGS_BYTES: usize = 64 * 1024;

/// Maximum serialized JSON byte size for `custom_request` responses (256 KiB).
pub const MAX_CUSTOM_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum breakpoints per category tracked in a single DAP session.
pub const MAX_BREAKPOINTS_PER_SESSION: usize = 512;

/// Default maximum nesting depth for `startDebugging` child-session trees.
pub const DEFAULT_MAX_CHILD_SESSION_DEPTH: usize = 4;

/// Default maximum total descendant sessions permitted in one `startDebugging` session tree.
pub const DEFAULT_MAX_CHILD_SESSIONS_PER_TREE: usize = 16;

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

/// Outbound & tracked function breakpoint record (`setFunctionBreakpoints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapFunctionBreakpointRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub verified: bool,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Access mode for DAP data/watchpoint breakpoints (`dataBreakpointInfo` / `setDataBreakpoints`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DapDataBreakpointAccessType {
    Read,
    Write,
    ReadWrite,
}

impl DapDataBreakpointAccessType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "readWrite",
        }
    }
}

/// DAP `dataBreakpointInfo` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapDataBreakpointInfoResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_id: Option<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_types: Vec<DapDataBreakpointAccessType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_persist: Option<bool>,
}

/// Outbound & tracked data/watchpoint breakpoint record (`setDataBreakpoints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapDataBreakpointRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub verified: bool,
    pub data_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_type: Option<DapDataBreakpointAccessType>,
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
    pub location: Option<DapSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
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

/// DAP `writeMemory` response body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DapWriteMemoryResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
}

fn default_loopback_host() -> String {
    "127.0.0.1".to_owned()
}

/// Wire transport configuration for a DAP debug adapter connection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DapTransport {
    /// Standard stdin/stdout pipes to the spawned adapter subprocess.
    #[default]
    Stdio,
    /// Localhost TCP transport (`127.0.0.1` only by default for SSRF protection).
    Tcp {
        #[serde(default = "default_loopback_host")]
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default)]
        connect_only: bool,
        #[serde(default)]
        allow_non_loopback: bool,
    },
    /// Unix domain socket transport (supported on Unix platforms; fails closed elsewhere).
    UnixSocket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
        #[serde(default)]
        connect_only: bool,
    },
}

impl DapTransport {
    /// Stdio pipe transport (default).
    pub const fn stdio() -> Self {
        Self::Stdio
    }

    /// Spawn a DAP adapter listening on an ephemeral `127.0.0.1` TCP port.
    pub fn tcp_spawn_loopback() -> Self {
        Self::Tcp {
            host: default_loopback_host(),
            port: None,
            connect_only: false,
            allow_non_loopback: false,
        }
    }

    /// Connect directly to an already-listening `127.0.0.1:<port>` DAP TCP server.
    pub fn tcp_connect_loopback(port: u16) -> Self {
        Self::Tcp {
            host: default_loopback_host(),
            port: Some(port),
            connect_only: true,
            allow_non_loopback: false,
        }
    }

    /// Spawn a DAP adapter listening on a Unix domain socket (`None` allocates a temporary socket).
    pub fn unix_socket_spawn(path: Option<PathBuf>) -> Self {
        Self::UnixSocket {
            path,
            connect_only: false,
        }
    }

    /// Connect directly to an already-listening Unix domain socket DAP server.
    pub fn unix_socket_connect(path: PathBuf) -> Self {
        Self::UnixSocket {
            path: Some(path),
            connect_only: true,
        }
    }

    /// Returns `true` iff this transport connects directly to an already-running external DAP
    /// server instead of spawning a supervised adapter subprocess.
    pub(crate) const fn is_connect_only(&self) -> bool {
        matches!(
            self,
            Self::Tcp {
                connect_only: true,
                ..
            } | Self::UnixSocket {
                connect_only: true,
                ..
            }
        )
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_pointer_reference: Option<String>,
    pub breakpoint_files: usize,
    pub breakpoint_count: usize,
    #[serde(default)]
    pub function_breakpoint_count: usize,
    pub instruction_breakpoint_count: usize,
    #[serde(default)]
    pub data_breakpoint_count: usize,
    pub output_bytes: u64,
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_session_ids: Vec<String>,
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

/// Validate and decode a `write_memory` payload encoded as standard base64 or hex (`0x...`,
/// `hex:...`, or whitespace-separated hex byte pairs), enforcing `max_bytes` before and after
/// decoding. Returns `(decoded_bytes, canonical_base64)`.
pub fn normalize_write_memory_payload(
    raw: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, String), DapError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DapError::InvalidArgument(
            "write_memory `data` must not be empty".to_owned(),
        ));
    }
    let max_encoded_len = max_bytes.saturating_mul(4).saturating_add(16);
    if trimmed.len() > max_encoded_len {
        return Err(DapError::InvalidArgument(format!(
            "write_memory `data` exceeds maximum encoded length for {max_bytes} byte(s)"
        )));
    }

    let decoded = if let Some(hex_body) = strip_hex_prefix(trimmed) {
        decode_hex_bytes(hex_body)?
    } else if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        bytes
    } else if let Some(bytes) = decode_spaced_hex_bytes(trimmed) {
        bytes
    } else {
        return Err(DapError::InvalidArgument(
            "write_memory `data` must be valid base64 or hex (`0x...`, `hex:...`, or space-separated hex bytes)"
                .to_owned(),
        ));
    };

    if decoded.is_empty() {
        return Err(DapError::InvalidArgument(
            "write_memory `data` decoded to 0 bytes".to_owned(),
        ));
    }
    if decoded.len() > max_bytes {
        return Err(DapError::InvalidArgument(format!(
            "write_memory payload ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            decoded.len()
        )));
    }

    let canonical_base64 = base64::engine::general_purpose::STANDARD.encode(&decoded);
    Ok((decoded, canonical_base64))
}

fn strip_hex_prefix(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return Some(rest);
    }
    let prefix = text.get(..4)?;
    if prefix.eq_ignore_ascii_case("hex:") {
        return text.get(4..);
    }
    None
}

fn decode_hex_bytes(raw_hex: &str) -> Result<Vec<u8>, DapError> {
    let mut digits: Vec<u8> = Vec::with_capacity(raw_hex.len());
    for byte in raw_hex.bytes() {
        if byte.is_ascii_whitespace() || byte == b'_' {
            continue;
        }
        if !byte.is_ascii_hexdigit() {
            return Err(DapError::InvalidArgument(
                "write_memory hex payload contains non-hexadecimal characters".to_owned(),
            ));
        }
        digits.push(byte);
    }
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err(DapError::InvalidArgument(
            "write_memory hex payload must contain a non-empty even number of hex digits"
                .to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for &[high_byte, low_byte] in digits.as_chunks::<2>().0 {
        let high = hex_nibble(high_byte)?;
        let low = hex_nibble(low_byte)?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn decode_spaced_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let bytes = token.as_bytes();
        if bytes.len() != 2 {
            return None;
        }
        let high = hex_nibble(bytes.first().copied()?).ok()?;
        let low = hex_nibble(bytes.get(1).copied()?).ok()?;
        out.push((high << 4) | low);
    }
    (!out.is_empty()).then_some(out)
}

fn hex_nibble(byte: u8) -> Result<u8, DapError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(DapError::InvalidArgument(
            "invalid hexadecimal digit".to_owned(),
        )),
    }
}

/// Format base64-encoded memory bytes into a 16-byte-per-row hex + ASCII dump matching upstream
/// `oh-my-soup/packages/coding-agent/src/tools/debug.ts`.
pub fn format_memory_hex_ascii(
    address: &str,
    data_base64: Option<&str>,
    unreadable_bytes: Option<u64>,
) -> String {
    let mut lines = vec![format!("Memory at {address}:")];
    match data_base64 {
        None | Some("") => lines.push("(no readable bytes)".to_owned()),
        Some(encoded) => match base64::engine::general_purpose::STANDARD.decode(encoded) {
            Ok(bytes) if bytes.is_empty() => lines.push("(no readable bytes)".to_owned()),
            Ok(bytes) => {
                for (row_idx, chunk) in bytes.chunks(16).enumerate() {
                    let offset = row_idx.saturating_mul(16);
                    let label = if offset == 0 {
                        address.to_owned()
                    } else {
                        format!("+0x{offset:x}")
                    };
                    let hex = chunk
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let ascii: String = chunk
                        .iter()
                        .map(|&byte| {
                            if (0x20..0x7f).contains(&byte) {
                                char::from(byte)
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    lines.push(format!("{label:<18} {hex:<47} |{ascii}|"));
                }
            }
            Err(_) => lines.push("(invalid base64 memory data)".to_owned()),
        },
    }
    if let Some(unreadable) = unreadable_bytes.filter(|&count| count > 0) {
        lines.push(format!("Unreadable bytes: {unreadable}"));
    }
    lines.join("\n")
}
