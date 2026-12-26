//! `oms-tool-dap` — Confined Debug Adapter Protocol (DAP) `Content-Length` session manager
//! and Protobuf stdio RPC server for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-allocation `Content-Length` cap (`DEFAULT_MAX_FRAME_BYTES` = 16 MiB) preventing OOM.
//! - Action classifier separating read-only inspection (`DEBUG_READONLY_ACTIONS` + `evaluate(watch)`
//!   -> `SchedulingClass::Read`, `ApprovalSeverity::Low`) from mutating/execution actions
//!   (`SchedulingClass::Exec`, `ApprovalSeverity::High`, and `attach` -> `ApprovalSeverity::Critical`,
//!   requiring explicit `DebugControl` / `ProcessSpawn` authority).
//! - Fail-closed workspace path containment on `launch.program`, `cwd`, and breakpoint `file` paths.
//! - Multi-session registry keyed by `session_id` with bounded output ring buffer and clean
//!   adapter process tree termination on `disconnect`, `terminate`, `Drop`, or revocation
//!   ([`DapTool::revoke_session`]).
//! - Adapters run in the OS sandbox unless [`DapExecutionMode::CleanEnvProcess`] is chosen. If the
//!   system cannot confine an adapter, it is not started.
//! - Terminal control sequences are removed from every result and error.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod framing;
pub mod policy;
pub mod registry;
pub mod session;
pub mod tool;
pub mod types;

use std::sync::Arc;

#[cfg(unix)]
pub use client::validate_unix_socket_path;
pub use client::{
    DEFAULT_DAP_REQUEST_TIMEOUT, DEFAULT_SOCKET_READY_TIMEOUT, DapClient, DapClientConfig,
    LiveDapRuntimeState, default_sanitized_dap_env, validate_dap_tcp_target,
};
pub use error::DapError;
pub use framing::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, DapWireMessage, encode_dap_frame,
    parse_content_length, read_dap_frame, write_dap_frame,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use policy::{
    DAP_ADAPTER_PROGRAM_HANDLE, DEBUG_CONTROL_HANDLE, DEBUG_READONLY_ACTIONS, DapAdapterPrincipal,
    DapWorkspaceRoot, DebugAction, DebugActionClassification, DebugAuthorityTier,
    WORKSPACE_ROOT_HANDLE, authorize_debug_action_from_specs, authorize_debug_action_with_kernel,
    classify_debug_action, is_readonly_action_name,
};
pub use registry::{
    AdapterDiscoveryMatch, BUILTIN_DAP_ADAPTER_COUNT, BuiltinDapAdapter, DapAdapterRegistry,
    DapTransportKind, MAX_REGISTERED_ADAPTERS, builtin_dap_adapters,
};
pub use session::{
    AdapterRuntime, DapAttachRequest, DapExecutionMode, DapLaunchRequest, DapSessionManager,
};
pub use tool::{DAP_TOOL_ID, DapTool, DapToolConfig, DebugAdapter};
pub use types::{
    BoundedOutputRing, DEFAULT_MAX_BUFFERED_EVENTS, DEFAULT_MAX_CHILD_SESSION_DEPTH,
    DEFAULT_MAX_CHILD_SESSIONS_PER_TREE, DEFAULT_MAX_OUTPUT_BYTES, DapBreakpointRecord,
    DapBufferedEvent, DapCapabilities, DapContinueOutcome, DapDataBreakpointAccessType,
    DapDataBreakpointInfoResponse, DapDataBreakpointRecord, DapDisassembledInstruction,
    DapEvaluateContext, DapEvaluateResponse, DapFunctionBreakpointRecord,
    DapInstructionBreakpointRecord, DapModule, DapReadMemoryResponse, DapScope, DapSessionStatus,
    DapSessionSummary, DapSource, DapSourceBreakpoint, DapStackFrame, DapThread, DapTransport,
    DapVariable, DapWriteMemoryResponse, MAX_BREAKPOINTS_PER_SESSION,
    MAX_CUSTOM_REQUEST_ARGS_BYTES, MAX_CUSTOM_REQUEST_COMMAND_LEN, MAX_CUSTOM_RESPONSE_BYTES,
    MAX_WRITE_MEMORY_BYTES, format_memory_hex_ascii, normalize_write_memory_payload,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-dap";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-dap`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-dap`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`DapTool`] for `config`.
pub fn build_rpc_server(config: DapToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(DapTool::new(config)))
}

/// Serve [`DapTool`] over process stdin/stdout using the OMS Protobuf RPC protocol.
pub async fn serve_tool_stdio(
    config: DapToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
