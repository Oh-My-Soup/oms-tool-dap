//! Typed error surface for `oms-tool-dap` (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).

use oms_confinement::ConfinementError;
use oms_contracts::SessionId;
use oms_sdk::{SdkError, sanitize_terminal_text};
use oms_wire::WireError;
use thiserror::Error;

/// Unified error type for DAP wire framing, action classification, `oms-kernel` capability
/// checks, workspace path containment, and multi-session debug lifecycle management.
#[derive(Debug, Error)]
pub enum DapError {
    /// Action denied due to missing capability (`DebugControl` / `ProcessSpawn` / `FsRead`).
    #[error("capability denied for DAP action `{action}`: {reason}")]
    CapabilityDenied { action: String, reason: String },

    /// Child adapter requested capabilities exceeding parent session authority.
    #[error("authority amplification denied for DAP adapter `{adapter_id}`: {reason}")]
    AuthorityAmplification { adapter_id: String, reason: String },

    /// Parent session lacks `Delegate` permission required to spawn a confined DAP adapter.
    #[error("delegation denied for DAP adapter `{adapter_id}`: {reason}")]
    DelegationDenied { adapter_id: String, reason: String },

    /// Parent session authority was revoked; adapter process tree killed.
    #[error("DAP adapter `{adapter_id}` in {session_id} has been revoked")]
    Revoked {
        adapter_id: String,
        session_id: SessionId,
    },

    /// Cross-OMS-session access attempt against a DAP debug session owned by another session.
    #[error("DAP session `{dap_session_id}` belongs to {owner}, not caller {caller}")]
    SessionMismatch {
        dap_session_id: String,
        owner: SessionId,
        caller: SessionId,
    },

    /// Confinement policy violates zero-ambient-authority invariant.
    #[error("invalid confinement policy for DAP adapter `{adapter_id}`: {reason}")]
    InvalidPolicy { adapter_id: String, reason: String },

    /// Underlying Linux OS confinement error (`oms-confinement`).
    #[error("OS confinement error: {0}")]
    Confinement(#[from] ConfinementError),

    /// Target `launch.program`, `cwd`, or breakpoint `file` escapes the authorized workspace root.
    #[error("path `{target}` rejected: outside authorized workspace ({reason})")]
    OutsideWorkspace { target: String, reason: String },

    /// Requested DAP debug session ID does not exist (or no active session exists).
    #[error("DAP session not found: {0}")]
    SessionNotFound(String),

    /// DAP `Content-Length` frame exceeded `max_frame_bytes` (checked pre-allocation).
    #[error(
        "DAP frame Content-Length ({content_length} bytes) exceeds max_frame_bytes ({max_frame_bytes} bytes)"
    )]
    FrameTooLarge {
        content_length: u64,
        max_frame_bytes: usize,
    },

    /// DAP header block exceeded `max_header_bytes` before `\r\n\r\n`.
    #[error("DAP header block exceeds max_header_bytes ({max_header_bytes} bytes)")]
    HeaderTooLarge { max_header_bytes: usize },

    /// Malformed `Content-Length` header or invalid DAP JSON wire message.
    #[error("DAP wire framing error: {0}")]
    Framing(String),

    /// Debug adapter returned `success: false` for a DAP command.
    #[error("DAP command `{command}` failed: {message}")]
    AdapterCommandFailed { command: String, message: String },

    /// DAP protocol or schema violation.
    #[error("DAP protocol error: {0}")]
    Protocol(String),

    /// DAP request or event wait exceeded bounded timeout.
    #[error("DAP `{command}` timed out after {timeout_ms}ms")]
    Timeout { command: String, timeout_ms: u64 },

    /// Invalid caller arguments.
    #[error("invalid DAP argument: {0}")]
    InvalidArgument(String),

    /// Underlying adapter stdio transport closed.
    #[error("DAP transport closed: {0}")]
    TransportClosed(String),

    /// OS I/O error.
    #[error("DAP I/O error: {0}")]
    Io(String),

    /// The connection ended after a request was sent. The adapter may have carried it out.
    #[error("DAP connection lost while a request was running: {0}")]
    ConnectionLost(String),
}

impl From<DapError> for SdkError {
    fn from(err: DapError) -> Self {
        // The message can quote text of the adapter or the debugged program.
        let message = sanitize_terminal_text(&err.to_string());
        match err {
            DapError::CapabilityDenied { .. }
            | DapError::AuthorityAmplification { .. }
            | DapError::DelegationDenied { .. }
            | DapError::Revoked { .. }
            | DapError::SessionMismatch { .. }
            | DapError::InvalidPolicy { .. }
            | DapError::Confinement(_)
            | DapError::OutsideWorkspace { .. } => Self::CapabilityDenied(message),
            DapError::SessionNotFound(_) => Self::NotFound(message),
            DapError::InvalidArgument(_) => Self::InvalidArgument(message),
            DapError::Timeout { .. } => Self::TimedOut(message),
            DapError::ConnectionLost(_) => {
                Self::ConnectionLost(WireError::ConnectionClosed(message))
            }
            _ => Self::Internal(message),
        }
    }
}
