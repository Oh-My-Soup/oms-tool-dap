//! Behavior-named integration tests for Wave 2A DAP parity features:
//! `write_memory`, `custom_request`, function/data/instruction breakpoints, IP-fallback
//! disassembly, hex+ASCII memory formatting, localhost TCP and Unix domain socket transports,
//! `startDebugging` child-session trees, and the 14-adapter default registry.

#![forbid(unsafe_code)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::Engine as _;
use oms_confinement::process_is_running;
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, ResourceHandleId,
    SessionId, ToolInvocation, ToolOutput, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_dap::{
    BUILTIN_DAP_ADAPTER_COUNT, BuiltinDapAdapter, DAP_TOOL_ID, DapAdapterRegistry, DapClientConfig,
    DapDataBreakpointAccessType, DapError, DapExecutionMode, DapLaunchRequest, DapSessionManager,
    DapTool, DapToolConfig, DapTransport, DapTransportKind, DebugAdapter,
    MAX_CUSTOM_REQUEST_ARGS_BYTES, MAX_CUSTOM_REQUEST_COMMAND_LEN, MAX_REGISTERED_ADAPTERS,
    MAX_WRITE_MEMORY_BYTES, format_memory_hex_ascii, normalize_write_memory_payload,
    validate_dap_tcp_target,
};
use serde_json::{Value, json};

const ADAPTER_MODE: DapExecutionMode = if cfg!(windows) {
    DapExecutionMode::CleanEnvProcess
} else {
    DapExecutionMode::OsConfined
};

fn mock_dap_adapter_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_dap_adapter"))
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in dap parity test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    session_id: SessionId,
    call_id: u64,
    args: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: DAP_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn text_of(output: &ToolOutput) -> &str {
    match output.content_blocks.as_slice() {
        [ContentBlock::Text { text }] => text,
        other => panic!("expected single text block, got {other:?}"),
    }
}

fn mock_tool(workspace: &Path, flags: &[&str]) -> DapTool {
    std::fs::write(workspace.join("app"), b"bin").expect("write mock binary");
    DapTool::new(
        DapToolConfig::new(workspace)
            .with_adapter_command("mock", mock_dap_adapter_bin(), flags.iter().copied())
            .with_execution_mode(ADAPTER_MODE),
    )
}

async fn run_tool(tool: &DapTool, session: SessionId, args: Value) -> Result<ToolOutput, SdkError> {
    let grants = tool.descriptor().required_capabilities;
    tool.execute(make_invocation(session, 1, args, grants), make_ctx(1))
        .await
}

async fn wait_until_pid_gone(pid: u32) -> bool {
    for _ in 0..80 {
        if !process_is_running(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    !process_is_running(pid)
}

// ============================================================================
// `write_memory` & `custom_request`
// ============================================================================

#[tokio::test]
async fn write_memory_validates_base64_and_hex_payloads_and_reads_back_written_bytes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(501);

    run_tool(
        &tool,
        session,
        json!({
            "action": "launch",
            "session_id": "mem-rw",
            "program": "app",
            "stop_on_entry": true
        }),
    )
    .await
    .expect("launch");

    // 1. Standard base64 payload ("Hello!")
    let write_b64 = run_tool(
        &tool,
        session,
        json!({
            "action": "write_memory",
            "memory_reference": "0x2000",
            "data": "SGVsbG8h",
            "offset": 4,
            "allow_partial": false
        }),
    )
    .await
    .expect("write base64 memory");
    assert!(text_of(&write_b64).contains("Memory write completed."));
    assert!(text_of(&write_b64).contains("Bytes written: 6"));
    assert!(text_of(&write_b64).contains("Offset: 4"));
    assert_eq!(write_b64.details_json["bytesWritten"], 6);
    assert_eq!(write_b64.details_json["bytesRequested"], 6);

    let read_b64 = run_tool(
        &tool,
        session,
        json!({
            "action": "read_memory",
            "memory_reference": "0x2000",
            "count": 6
        }),
    )
    .await
    .expect("read back written base64 memory");
    assert!(text_of(&read_b64).contains("48 65 6c 6c 6f 21"));
    assert!(text_of(&read_b64).contains("|Hello!|"));

    // 2. Hex `0x` prefix ("OMS!")
    let write_hex = run_tool(
        &tool,
        session,
        json!({
            "action": "write_memory",
            "memory_reference": "0x3000",
            "data": "0x4f4d5321"
        }),
    )
    .await
    .expect("write 0x hex memory");
    assert_eq!(write_hex.details_json["bytesWritten"], 4);

    let read_hex = run_tool(
        &tool,
        session,
        json!({
            "action": "read_memory",
            "memory_reference": "0x3000",
            "count": 4
        }),
    )
    .await
    .expect("read back 0x hex memory");
    assert!(text_of(&read_hex).contains("4f 4d 53 21"));
    assert!(text_of(&read_hex).contains("|OMS!|"));

    // 3. `hex:` prefix and space-separated hex bytes
    let (bytes_prefixed, _) =
        normalize_write_memory_payload("hex:41 42 43 44", MAX_WRITE_MEMORY_BYTES)
            .expect("hex: payload");
    assert_eq!(bytes_prefixed, b"ABCD");

    let (bytes_spaced, _) = normalize_write_memory_payload("de ad be ef", MAX_WRITE_MEMORY_BYTES)
        .expect("spaced hex payload");
    assert_eq!(bytes_spaced, [0xde, 0xad, 0xbe, 0xef]);

    tool.shutdown_all().await;
}

#[tokio::test]
async fn write_memory_rejects_malformed_empty_and_oversized_payloads_fail_closed() {
    for bad in [
        "",
        "   ",
        "0x",
        "0x123",
        "0xzzzz",
        "hex:",
        "!!!not-base64!!!",
    ] {
        let err = normalize_write_memory_payload(bad, MAX_WRITE_MEMORY_BYTES)
            .expect_err(&format!("malformed payload `{bad}` must fail closed"));
        assert!(matches!(err, DapError::InvalidArgument(_)), "{err:?}");
    }

    let oversized_bytes = vec![0xab_u8; MAX_WRITE_MEMORY_BYTES + 1];
    let oversized_b64 = base64::engine::general_purpose::STANDARD.encode(&oversized_bytes);
    let err = normalize_write_memory_payload(&oversized_b64, MAX_WRITE_MEMORY_BYTES)
        .expect_err("payload exceeding MAX_WRITE_MEMORY_BYTES must fail closed");
    assert!(
        matches!(&err, DapError::InvalidArgument(msg) if msg.contains("exceeds maximum")),
        "{err:?}"
    );

    // Adapter lacking `supportsWriteMemoryRequest` fails cleanly.
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &["--no-write-memory"]);
    let session = SessionId::new(502);
    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    let err = run_tool(
        &tool,
        session,
        json!({
            "action": "write_memory",
            "memory_reference": "0x2000",
            "data": "AA=="
        }),
    )
    .await
    .expect_err("write_memory without adapter capability must fail");
    assert!(
        err.to_string().contains("supportsWriteMemoryRequest"),
        "{err:?}"
    );
    tool.shutdown_all().await;
}

#[tokio::test]
async fn custom_request_roundtrips_json_and_enforces_request_and_response_bounds() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(503);

    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    // 1. Valid custom request roundtrip + terminal control sanitization.
    let echoed = run_tool(
        &tool,
        session,
        json!({
            "action": "custom_request",
            "command": "echoCustom",
            "arguments": { "tag": "\u{1b}[31mclean\u{1b}[0m", "count": 7 }
        }),
    )
    .await
    .expect("custom_request echoCustom");
    assert!(text_of(&echoed).contains("echoCustom response:"));
    assert!(!text_of(&echoed).contains('\u{1b}'));
    assert_eq!(echoed.details_json["customBody"]["echoed"]["tag"], "clean");
    assert_eq!(echoed.details_json["customBody"]["echoed"]["count"], 7);

    // 2. Reject invalid command names (empty, whitespace, control chars, too long).
    let long_cmd = "a".repeat(MAX_CUSTOM_REQUEST_COMMAND_LEN + 1);
    for bad_cmd in ["", "   ", "bad cmd", "bad\ncmd", long_cmd.as_str()] {
        let err = run_tool(
            &tool,
            session,
            json!({
                "action": "custom_request",
                "command": bad_cmd
            }),
        )
        .await
        .expect_err(&format!("invalid custom command `{bad_cmd:?}` must fail"));
        assert!(matches!(err, SdkError::InvalidArgument(_)), "{err:?}");
    }

    // 3. Reject non-object arguments and oversized arguments (> MAX_CUSTOM_REQUEST_ARGS_BYTES).
    let non_obj_err = run_tool(
        &tool,
        session,
        json!({
            "action": "custom_request",
            "command": "echoCustom",
            "arguments": [1, 2, 3]
        }),
    )
    .await
    .expect_err("non-object custom arguments must fail");
    assert!(
        matches!(non_obj_err, SdkError::InvalidArgument(_)),
        "{non_obj_err:?}"
    );

    let huge_arg = "x".repeat(MAX_CUSTOM_REQUEST_ARGS_BYTES + 128);
    let huge_arg_err = run_tool(
        &tool,
        session,
        json!({
            "action": "custom_request",
            "command": "echoCustom",
            "arguments": { "blob": huge_arg }
        }),
    )
    .await
    .expect_err("oversized custom arguments must fail closed");
    assert!(
        matches!(huge_arg_err, SdkError::InvalidArgument(_)),
        "{huge_arg_err:?}"
    );

    // 4. Reject oversized response (> MAX_CUSTOM_RESPONSE_BYTES) fail-closed.
    let huge_resp_err = run_tool(
        &tool,
        session,
        json!({
            "action": "custom_request",
            "command": "oversizeCustom"
        }),
    )
    .await
    .expect_err("oversized custom response must fail closed");
    assert!(
        huge_resp_err
            .to_string()
            .contains("exceeds max_frame_bytes"),
        "{huge_resp_err:?}"
    );

    tool.shutdown_all().await;
}

// ============================================================================
// Function, Data/Watchpoint, & Instruction Breakpoints
// ============================================================================

#[tokio::test]
async fn function_breakpoints_set_list_and_remove_via_breakpoint_and_explicit_actions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(504);

    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    // Set via `set_breakpoint` with `function` (matching upstream `debug.ts`).
    let first = run_tool(
        &tool,
        session,
        json!({
            "action": "set_breakpoint",
            "function": "compute_target",
            "condition": "counter > 0"
        }),
    )
    .await
    .expect("set function breakpoint via set_breakpoint");
    assert!(text_of(&first).contains("Function breakpoints:"));
    assert!(text_of(&first).contains("compute_target: verified"));
    assert_eq!(first.details_json["snapshot"]["functionBreakpointCount"], 1);

    // Set a second via explicit `set_function_breakpoint`.
    let second = run_tool(
        &tool,
        session,
        json!({
            "action": "set_function_breakpoint",
            "function": "helper_fn",
            "hit_condition": "== 3"
        }),
    )
    .await
    .expect("set function breakpoint via set_function_breakpoint");
    assert_eq!(
        second.details_json["snapshot"]["functionBreakpointCount"],
        2
    );
    assert!(text_of(&second).contains("helper_fn: verified"));

    // Remove first via `remove_breakpoint` with `function`.
    let after_first_rm = run_tool(
        &tool,
        session,
        json!({
            "action": "remove_breakpoint",
            "function": "compute_target"
        }),
    )
    .await
    .expect("remove function breakpoint via remove_breakpoint");
    assert_eq!(
        after_first_rm.details_json["snapshot"]["functionBreakpointCount"],
        1
    );

    // Remove remaining via `remove_function_breakpoint`.
    let after_second_rm = run_tool(
        &tool,
        session,
        json!({
            "action": "remove_function_breakpoint",
            "function": "helper_fn"
        }),
    )
    .await
    .expect("remove function breakpoint via remove_function_breakpoint");
    assert_eq!(
        after_second_rm.details_json["snapshot"]["functionBreakpointCount"],
        0
    );
    assert!(text_of(&after_second_rm).contains("(none)"));

    tool.shutdown_all().await;

    // Adapter lacking `supportsFunctionBreakpoints` fails closed.
    let no_fn_tool = mock_tool(tmp.path(), &["--no-function-breakpoints"]);
    run_tool(
        &no_fn_tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");
    let err = run_tool(
        &no_fn_tool,
        session,
        json!({ "action": "set_function_breakpoint", "function": "main" }),
    )
    .await
    .expect_err("adapter without function breakpoints must refuse");
    assert!(
        err.to_string().contains("supportsFunctionBreakpoints"),
        "{err:?}"
    );
    no_fn_tool.shutdown_all().await;
}

#[tokio::test]
async fn data_breakpoint_info_and_watchpoint_set_remove_lifecycle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(505);

    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    let info = run_tool(
        &tool,
        session,
        json!({
            "action": "data_breakpoint_info",
            "name": "counter",
            "variable_ref": 200
        }),
    )
    .await
    .expect("data_breakpoint_info");
    assert!(text_of(&info).contains("Data ID: watch:counter"));
    assert!(text_of(&info).contains("Access types: read, write, readWrite"));
    assert_eq!(
        info.details_json["dataBreakpointInfo"]["dataId"],
        "watch:counter"
    );

    let unwatchable = run_tool(
        &tool,
        session,
        json!({
            "action": "data_breakpoint_info",
            "name": "unwatchable"
        }),
    )
    .await
    .expect("data_breakpoint_info unwatchable");
    assert!(text_of(&unwatchable).contains("Data ID: (not available)"));

    let set_out = run_tool(
        &tool,
        session,
        json!({
            "action": "set_data_breakpoint",
            "data_id": "watch:counter",
            "access_type": "write",
            "condition": "counter > 10"
        }),
    )
    .await
    .expect("set_data_breakpoint");
    assert!(text_of(&set_out).contains("watch:counter: verified (write) if counter > 10"));
    assert_eq!(set_out.details_json["snapshot"]["dataBreakpointCount"], 1);
    assert_eq!(DapDataBreakpointAccessType::ReadWrite.as_str(), "readWrite");

    let removed = run_tool(
        &tool,
        session,
        json!({
            "action": "remove_data_breakpoint",
            "data_id": "watch:counter"
        }),
    )
    .await
    .expect("remove_data_breakpoint");
    assert_eq!(removed.details_json["snapshot"]["dataBreakpointCount"], 0);
    assert!(text_of(&removed).contains("(none)"));

    tool.shutdown_all().await;

    // Adapter lacking `supportsDataBreakpoints` fails closed.
    let no_data_tool = mock_tool(tmp.path(), &["--no-data-breakpoints"]);
    run_tool(
        &no_data_tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");
    let err = run_tool(
        &no_data_tool,
        session,
        json!({ "action": "data_breakpoint_info", "name": "counter" }),
    )
    .await
    .expect_err("adapter without data breakpoints must refuse");
    assert!(
        err.to_string().contains("supportsDataBreakpoints"),
        "{err:?}"
    );
    no_data_tool.shutdown_all().await;
}

#[tokio::test]
async fn instruction_breakpoints_support_setting_and_selective_or_full_removal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(506);

    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    for (iref, offset) in [
        ("0x401000", Some(0)),
        ("0x401000", Some(4)),
        ("0x402000", None),
    ] {
        let mut req = json!({
            "action": "set_instruction_breakpoint",
            "instruction_reference": iref
        });
        if let Some(off) = offset {
            req["offset"] = json!(off);
        }
        run_tool(&tool, session, req)
            .await
            .expect("set_instruction_breakpoint");
    }

    // Remove only `0x401000+0`, leaving `0x401000+4` and `0x402000`.
    let selective = run_tool(
        &tool,
        session,
        json!({
            "action": "remove_instruction_breakpoint",
            "instruction_reference": "0x401000",
            "offset": 0
        }),
    )
    .await
    .expect("selective remove_instruction_breakpoint");
    assert_eq!(
        selective.details_json["snapshot"]["instructionBreakpointCount"],
        2
    );
    assert!(text_of(&selective).contains("0x401000+4: verified"));
    assert!(text_of(&selective).contains("0x402000: verified"));

    // Remove all remaining breakpoints at `0x401000` by omitting `offset`.
    let full_ref = run_tool(
        &tool,
        session,
        json!({
            "action": "remove_instruction_breakpoint",
            "instruction_reference": "0x401000"
        }),
    )
    .await
    .expect("full remove_instruction_breakpoint");
    assert_eq!(
        full_ref.details_json["snapshot"]["instructionBreakpointCount"],
        1
    );
    assert!(!text_of(&full_ref).contains("0x401000"));
    assert!(text_of(&full_ref).contains("0x402000: verified"));

    tool.shutdown_all().await;
}

#[tokio::test]
async fn new_mutating_actions_preserve_unconfined_and_readonly_security_invariants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let tool = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(DebugAdapter {
        name: "free".to_owned(),
        program: mock_dap_adapter_bin(),
        args: Vec::new(),
        languages: Vec::new(),
        execution_mode: DapExecutionMode::CleanEnvProcess,
        env: None,
    }));
    let session = SessionId::new(507);
    let full_grants = tool.descriptor().required_capabilities;
    tool.execute(
        make_invocation(
            session,
            1,
            json!({
                "action": "launch",
                "session_id": "free-sec",
                "adapter": "free",
                "program": "app",
                "stop_on_entry": true
            }),
            full_grants.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("launch unconfined");

    let readonly_grants = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }];

    for denied_action in [
        json!({ "action": "set_function_breakpoint", "session_id": "free-sec", "function": "main" }),
        json!({ "action": "data_breakpoint_info", "session_id": "free-sec", "name": "counter" }),
        json!({ "action": "set_data_breakpoint", "session_id": "free-sec", "data_id": "watch:counter" }),
        json!({ "action": "write_memory", "session_id": "free-sec", "memory_reference": "0x2000", "data": "AA==" }),
        json!({ "action": "custom_request", "session_id": "free-sec", "command": "echoCustom" }),
    ] {
        // Must fail closed on empty grants and on read-only grants.
        for grants in [Vec::new(), readonly_grants.clone()] {
            let err = tool
                .execute(
                    make_invocation(session, 2, denied_action.clone(), grants),
                    make_ctx(2),
                )
                .await
                .expect_err(&format!(
                    "unconfined action {denied_action} must fail closed without full-access grants"
                ));
            assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
        }
    }

    tool.shutdown_all().await;
}

// ============================================================================
// IP-Fallback Disassembly & Hex+ASCII Memory Formatting
// ============================================================================

#[tokio::test]
async fn disassemble_falls_back_to_current_frame_instruction_pointer_when_memory_reference_omitted()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let session = SessionId::new(508);

    run_tool(
        &tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");

    // Omit `memory_reference` without calling `stack_trace` first: automatically resolves top frame IP.
    let disasm_top = run_tool(
        &tool,
        session,
        json!({
            "action": "disassemble",
            "instruction_count": 4
        }),
    )
    .await
    .expect("disassemble with automatic IP fallback");
    assert_eq!(disasm_top.details_json["memoryReference"], "0x401000");
    assert!(text_of(&disasm_top).contains("0x401000"));
    assert!(text_of(&disasm_top).contains("push rbp"));
    assert!(text_of(&disasm_top).contains("<compute_target>"));

    // Explicit `frame_id` for caller frame resolves `0x401040`.
    let disasm_caller = run_tool(
        &tool,
        session,
        json!({
            "action": "disassemble",
            "frame_id": 8,
            "instruction_count": 2
        }),
    )
    .await
    .expect("disassemble with frame_id IP fallback");
    assert_eq!(disasm_caller.details_json["memoryReference"], "0x401040");
    assert!(text_of(&disasm_caller).contains("0x401040"));

    tool.shutdown_all().await;

    // Adapter omitting `instructionPointerReference` rejects omitted `memory_reference`.
    let no_ip_tool = mock_tool(tmp.path(), &["--no-ip-ref"]);
    run_tool(
        &no_ip_tool,
        session,
        json!({ "action": "launch", "program": "app", "stop_on_entry": true }),
    )
    .await
    .expect("launch");
    let err = run_tool(
        &no_ip_tool,
        session,
        json!({ "action": "disassemble", "instruction_count": 4 }),
    )
    .await
    .expect_err("disassemble without memory_reference or IP must fail");
    assert!(matches!(err, SdkError::InvalidArgument(_)), "{err:?}");
    no_ip_tool.shutdown_all().await;
}

#[test]
fn read_memory_formats_multi_row_hex_and_ascii_dump_with_unreadable_tail() {
    let mut payload = b"0123456789ABCDEF".to_vec();
    payload.extend_from_slice(&[0x00, b'O', b'M', b'S', 0x7f, 0xff]);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&payload);

    let formatted = format_memory_hex_ascii("0x7fff0000", Some(&encoded), Some(4));
    let lines: Vec<&str> = formatted.lines().collect();
    assert_eq!(lines.len(), 4, "got:\n{formatted}");
    assert_eq!(lines[0], "Memory at 0x7fff0000:");
    assert!(lines[1].starts_with("0x7fff0000"));
    assert!(lines[1].contains("30 31 32 33 34 35 36 37 38 39 41 42 43 44 45 46"));
    assert!(lines[1].ends_with("|0123456789ABCDEF|"));
    assert!(lines[2].starts_with("+0x10"));
    assert!(lines[2].contains("00 4f 4d 53 7f ff"));
    assert!(lines[2].ends_with("|.OMS..|"));
    assert_eq!(lines[3], "Unreadable bytes: 4");

    let empty = format_memory_hex_ascii("0x1000", None, None);
    assert!(empty.contains("(no readable bytes)"));
}

// ============================================================================
// TCP & Unix Domain Socket Transports + SSRF Protection
// ============================================================================

#[tokio::test]
async fn tcp_transport_rejects_non_loopback_hosts_by_default_for_ssrf_safety() {
    assert_eq!(
        validate_dap_tcp_target("127.0.0.1", 4711, false).expect("127.0.0.1 allowed"),
        "127.0.0.1:4711"
    );

    for ssrf_host in [
        "169.254.169.254",
        "10.0.0.1",
        "192.168.1.1",
        "0.0.0.0",
        "::1",
        "[::1]",
        "127.0.0.2",
        "example.com",
    ] {
        let err = validate_dap_tcp_target(ssrf_host, 4711, false)
            .expect_err(&format!("non-loopback host `{ssrf_host}` must be denied"));
        assert!(matches!(err, DapError::CapabilityDenied { .. }), "{err:?}");
    }

    assert!(matches!(
        validate_dap_tcp_target("127.0.0.1", 0, false),
        Err(DapError::InvalidArgument(_))
    ));

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");

    let err = mgr
        .launch_with_transport(
            SessionId::new(509),
            DapLaunchRequest {
                dap_session_id: Some("ssrf-blocked".to_owned()),
                adapter_name: "js-debug".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
                program: "app".to_owned(),
                program_args: Vec::new(),
                cwd: None,
                stop_on_entry: true,
                accepts_directory_program: false,
                principal: None,
                runtime: None,
            },
            DapTransport::Tcp {
                host: "169.254.169.254".to_owned(),
                port: Some(80),
                connect_only: false,
                allow_non_loopback: false,
            },
        )
        .await
        .expect_err("SSRF host must fail closed before spawning");
    assert!(matches!(err, DapError::CapabilityDenied { .. }), "{err:?}");
}

#[tokio::test]
async fn tcp_mock_dap_transport_spawn_placeholder_banner_and_direct_connect_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let caller = SessionId::new(510);

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");

    // 1. Spawn TCP adapter using `${port}` substitution (js-debug / go-dlv pattern).
    let snap = mgr
        .launch_with_transport(
            caller,
            DapLaunchRequest {
                dap_session_id: Some("tcp-sub".to_owned()),
                adapter_name: "js-debug".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
                program: "app".to_owned(),
                program_args: Vec::new(),
                cwd: None,
                stop_on_entry: true,
                accepts_directory_program: false,
                principal: None,
                runtime: None,
            },
            DapTransport::tcp_spawn_loopback(),
        )
        .await
        .expect("launch TCP adapter with ${port}");
    assert_eq!(snap.session_id, "tcp-sub");
    let tcp_port = mgr
        .adapter_tcp_port(caller, Some("tcp-sub"))
        .await
        .expect("tcp port lookup")
        .expect("tcp port set");
    assert!(tcp_port >= 1);
    let tcp_pid = mgr
        .adapter_pid(caller, Some("tcp-sub"))
        .await
        .expect("pid lookup")
        .expect("pid set");

    let (_, threads) = mgr
        .threads(caller, Some("tcp-sub"))
        .await
        .expect("threads over TCP");
    assert_eq!(threads.len(), 2);

    // 2. Direct connect (`connect_only`) to the same live TCP mock DAP server!
    let direct_snap = mgr
        .launch_with_transport(
            caller,
            DapLaunchRequest {
                dap_session_id: Some("tcp-direct".to_owned()),
                adapter_name: "js-debug".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: Vec::new(),
                program: "app".to_owned(),
                program_args: Vec::new(),
                cwd: None,
                stop_on_entry: true,
                accepts_directory_program: false,
                principal: None,
                runtime: None,
            },
            DapTransport::tcp_connect_loopback(tcp_port),
        )
        .await
        .expect("direct connect to loopback TCP DAP server");
    assert_eq!(direct_snap.session_id, "tcp-direct");
    let (_, direct_threads) = mgr
        .threads(caller, Some("tcp-direct"))
        .await
        .expect("threads over direct TCP");
    assert_eq!(direct_threads.len(), 2);

    mgr.disconnect(caller, Some("tcp-direct"), true)
        .await
        .expect("disconnect direct TCP");
    mgr.disconnect(caller, Some("tcp-sub"), true)
        .await
        .expect("disconnect spawned TCP");
    assert!(
        wait_until_pid_gone(tcp_pid).await,
        "TCP mock adapter PID {tcp_pid} must be reaped"
    );

    // 3. Spawn TCP adapter using `--port 0` dynamic stdout banner port discovery (codelldb pattern).
    let banner_snap = mgr
        .launch_with_transport(
            caller,
            DapLaunchRequest {
                dap_session_id: Some("tcp-banner".to_owned()),
                adapter_name: "codelldb".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: vec!["--port".to_owned(), "0".to_owned()],
                program: "app".to_owned(),
                program_args: Vec::new(),
                cwd: None,
                stop_on_entry: true,
                accepts_directory_program: false,
                principal: None,
                runtime: None,
            },
            DapTransport::tcp_spawn_loopback(),
        )
        .await
        .expect("launch TCP adapter with --port 0 banner discovery");
    assert_eq!(banner_snap.session_id, "tcp-banner");
    let banner_pid = mgr
        .adapter_pid(caller, Some("tcp-banner"))
        .await
        .expect("pid lookup")
        .expect("pid set");
    let (_, banner_threads) = mgr
        .threads(caller, Some("tcp-banner"))
        .await
        .expect("threads over banner-discovered TCP");
    assert_eq!(banner_threads.len(), 2);

    mgr.disconnect(caller, Some("tcp-banner"), true)
        .await
        .expect("disconnect banner TCP");
    assert!(wait_until_pid_gone(banner_pid).await);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_mock_dap_transport_spawn_and_connect_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let caller = SessionId::new(511);

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");

    // 1. Auto-allocated temporary socket (`--listen=unix:<path>`, matching `dlv dap`).
    let auto_snap = mgr
        .launch_with_transport(
            caller,
            DapLaunchRequest {
                dap_session_id: Some("uds-auto".to_owned()),
                adapter_name: "delve".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: Vec::new(),
                program: "app".to_owned(),
                program_args: Vec::new(),
                cwd: None,
                stop_on_entry: true,
                accepts_directory_program: false,
                principal: None,
                runtime: None,
            },
            DapTransport::unix_socket_spawn(None),
        )
        .await
        .expect("launch UDS adapter");
    assert_eq!(auto_snap.session_id, "uds-auto");
    let uds_pid = mgr
        .adapter_pid(caller, Some("uds-auto"))
        .await
        .expect("pid lookup")
        .expect("pid set");

    let (_, threads) = mgr
        .threads(caller, Some("uds-auto"))
        .await
        .expect("threads over UDS");
    assert_eq!(threads.len(), 2);

    mgr.disconnect(caller, Some("uds-auto"), true)
        .await
        .expect("disconnect UDS");
    assert!(wait_until_pid_gone(uds_pid).await);

    // 2. Explicit socket path + second direct client connection via `unix_socket_connect`.
    let explicit_sock = PathBuf::from(format!("/tmp/oms-dap-test-{}.sock", std::process::id()));
    drop(std::fs::remove_file(&explicit_sock));

    mgr.launch_with_transport(
        caller,
        DapLaunchRequest {
            dap_session_id: Some("uds-host".to_owned()),
            adapter_name: "delve".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: vec!["--unix-socket".to_owned(), "${socket}".to_owned()],
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
        DapTransport::unix_socket_spawn(Some(explicit_sock.clone())),
    )
    .await
    .expect("launch explicit UDS adapter");

    mgr.launch_with_transport(
        caller,
        DapLaunchRequest {
            dap_session_id: Some("uds-client".to_owned()),
            adapter_name: "delve".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
        DapTransport::unix_socket_connect(explicit_sock.clone()),
    )
    .await
    .expect("connect directly to UDS DAP server");

    let (_, client_threads) = mgr
        .threads(caller, Some("uds-client"))
        .await
        .expect("threads over direct UDS");
    assert_eq!(client_threads.len(), 2);

    mgr.shutdown_all().await;
    drop(std::fs::remove_file(&explicit_sock));
}

// ============================================================================
// `startDebugging` Child-Session Tree Lifecycle
// ============================================================================

#[tokio::test]
async fn start_debugging_manages_bounded_child_session_tree_and_synchronized_teardown() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    std::fs::write(tmp.path().join("main.rs"), "fn main() {}\n").expect("write main.rs");
    let caller = SessionId::new(512);

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager")
    .with_child_session_limits(2, 4);

    mgr.launch_with_transport(
        caller,
        DapLaunchRequest {
            dap_session_id: Some("tree-root".to_owned()),
            adapter_name: "js-debug".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
        DapTransport::tcp_spawn_loopback(),
    )
    .await
    .expect("launch TCP root session");

    let root_pid = mgr
        .adapter_pid(caller, Some("tree-root"))
        .await
        .expect("pid lookup")
        .expect("root pid");

    // Pre-seed breakpoints on root so child session inherits them during startDebugging handshake.
    mgr.set_breakpoint(caller, Some("tree-root"), "main.rs", 1, None, None)
        .await
        .expect("set root source breakpoint");
    mgr.set_function_breakpoint(
        caller,
        Some("tree-root"),
        "compute_target".to_owned(),
        None,
        None,
    )
    .await
    .expect("set root function breakpoint");

    // 1. Trigger `startDebugging` reverse request on root -> spawns depth-1 child!
    let (root_snap, trigger_child) = mgr
        .custom_request(
            caller,
            Some("tree-root"),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "worker-child" }
            })),
        )
        .await
        .expect("trigger child startDebugging");
    assert_eq!(trigger_child["accepted"], true, "{trigger_child:?}");
    assert_eq!(root_snap.child_session_ids.len(), 1);
    let child_id = root_snap.child_session_ids[0].clone();

    // Child session is registered, owns its own DAP socket, and inherited root breakpoints!
    let sessions = mgr.list_sessions(caller).await;
    assert_eq!(sessions.len(), 2);
    let child_summary = sessions
        .iter()
        .find(|entry| entry.session_id == child_id)
        .expect("child summary");
    assert_eq!(
        child_summary.parent_session_id.as_deref(),
        Some("tree-root")
    );
    assert_eq!(child_summary.breakpoint_count, 1);
    assert_eq!(child_summary.function_breakpoint_count, 1);

    let (_, root_echo) = mgr
        .custom_request(caller, Some("tree-root"), "echoCustom", Some(json!({})))
        .await
        .expect("root echo");
    let (_, child_echo) = mgr
        .custom_request(caller, Some(&child_id), "echoCustom", Some(json!({})))
        .await
        .expect("child echo");
    assert_ne!(
        root_echo["connectionId"], child_echo["connectionId"],
        "child session must communicate over an independent DAP connection"
    );

    // 2. Trigger `startDebugging` on child -> spawns depth-2 grandchild!
    let (child_snap, trigger_grandchild) = mgr
        .custom_request(
            caller,
            Some(&child_id),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "worker-grandchild" }
            })),
        )
        .await
        .expect("trigger grandchild startDebugging");
    assert_eq!(
        trigger_grandchild["accepted"], true,
        "{trigger_grandchild:?}"
    );
    assert_eq!(child_snap.child_session_ids.len(), 1);
    let grandchild_id = child_snap.child_session_ids[0].clone();
    assert_eq!(mgr.list_sessions(caller).await.len(), 3);

    // 3. Depth 3 exceeds `max_depth == 2` -> denied fail-closed!
    let (_, denied_depth) = mgr
        .custom_request(
            caller,
            Some(&grandchild_id),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "too-deep" }
            })),
        )
        .await
        .expect("trigger depth-exceeded startDebugging");
    assert_eq!(denied_depth["accepted"], false, "{denied_depth:?}");
    assert!(
        denied_depth["message"]
            .as_str()
            .is_some_and(|msg| msg.contains("maximum depth")),
        "{denied_depth:?}"
    );
    assert_eq!(mgr.list_sessions(caller).await.len(), 3);

    // 4. Synchronized teardown: disconnecting root removes root, child, and grandchild together!
    mgr.disconnect(caller, Some("tree-root"), true)
        .await
        .expect("disconnect root");
    assert!(
        mgr.list_sessions(caller).await.is_empty(),
        "tearing down parent must tear down entire child-session tree"
    );
    assert!(wait_until_pid_gone(root_pid).await);
}

#[tokio::test]
async fn start_debugging_enforces_tree_count_limit_and_workspace_containment() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let caller = SessionId::new(513);

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager")
    .with_child_session_limits(4, 2);

    mgr.launch_with_transport(
        caller,
        DapLaunchRequest {
            dap_session_id: Some("bounded-root".to_owned()),
            adapter_name: "js-debug".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
        DapTransport::tcp_spawn_loopback(),
    )
    .await
    .expect("launch bounded root");

    // Outside-workspace `cwd` or `program` in `startDebugging` configuration is rejected fail-closed!
    for bad_cfg in [
        json!({ "request": "launch", "configuration": { "cwd": "/etc" } }),
        json!({ "request": "launch", "configuration": { "program": "../outside_bin" } }),
    ] {
        let (_, resp) = mgr
            .custom_request(
                caller,
                Some("bounded-root"),
                "triggerStartDebugging",
                Some(bad_cfg),
            )
            .await
            .expect("trigger bad workspace startDebugging");
        assert_eq!(resp["accepted"], false, "{resp:?}");
        assert!(
            resp["message"]
                .as_str()
                .is_some_and(|msg| msg.contains("outside authorized workspace")),
            "{resp:?}"
        );
    }

    // Two valid children succeed; third child hits `max_children_per_tree == 2`!
    for idx in 1..=2 {
        let (_, resp) = mgr
            .custom_request(
                caller,
                Some("bounded-root"),
                "triggerStartDebugging",
                Some(json!({
                    "request": "attach",
                    "configuration": { "name": format!("child-{idx}") }
                })),
            )
            .await
            .expect("trigger allowed child");
        assert_eq!(resp["accepted"], true, "child {idx}: {resp:?}");
    }

    let (_, third_denied) = mgr
        .custom_request(
            caller,
            Some("bounded-root"),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "child-overflow" }
            })),
        )
        .await
        .expect("trigger overflow child");
    assert_eq!(third_denied["accepted"], false, "{third_denied:?}");
    assert!(
        third_denied["message"]
            .as_str()
            .is_some_and(|msg| msg.contains("count limit")),
        "{third_denied:?}"
    );
    assert_eq!(mgr.list_sessions(caller).await.len(), 3);

    mgr.shutdown_all().await;
}

// ============================================================================
// 14-Adapter Default Registry & Language/Root-Marker Auto-Discovery
// ============================================================================

#[test]
fn builtin_registry_exposes_all_fourteen_default_adapters_and_aliases() {
    let registry = DapAdapterRegistry::builtin();
    assert_eq!(registry.len(), BUILTIN_DAP_ADAPTER_COUNT);
    assert_eq!(registry.len(), 14);
    assert!(!registry.is_empty());

    let expected_names = [
        "codelldb",
        "lldb-dap",
        "gdb",
        "delve",
        "debugpy",
        "js-debug",
        "netcoredbg",
        "java-debug",
        "ruby-debug",
        "php-debug",
        "go-dlv",
        "bashdb",
        "perl-debug",
        "rdbg",
    ];
    for name in expected_names {
        let found = registry
            .get(name)
            .unwrap_or_else(|| panic!("missing built-in adapter `{name}`"));
        assert_eq!(found.name, name);
    }

    // Aliases resolve cleanly.
    assert_eq!(registry.get("dlv").expect("dlv alias").name, "delve");
    assert_eq!(
        registry
            .get("js-debug-adapter")
            .expect("js-debug alias")
            .name,
        "js-debug"
    );
    assert_eq!(
        registry.get("php-debug-adapter").expect("php alias").name,
        "php-debug"
    );
    assert_eq!(
        registry.get("bash-debug-adapter").expect("bash alias").name,
        "bashdb"
    );

    // Transports match expected adapter modes.
    assert_eq!(
        registry.get("codelldb").unwrap().transport,
        DapTransportKind::Tcp
    );
    assert_eq!(
        registry.get("js-debug").unwrap().transport,
        DapTransportKind::Tcp
    );
    assert_eq!(
        registry.get("delve").unwrap().transport,
        DapTransportKind::UnixSocket
    );
    assert_eq!(
        registry.get("go-dlv").unwrap().transport,
        DapTransportKind::Tcp
    );
    assert_eq!(
        registry.get("gdb").unwrap().transport,
        DapTransportKind::Stdio
    );
}

#[test]
fn adapter_registry_discovers_by_language_extension_and_workspace_root_markers() {
    let registry = DapAdapterRegistry::builtin();

    // 1. Rust workspace with `Cargo.toml`
    let rust_ws = tempfile::tempdir().expect("rust tempdir");
    std::fs::write(rust_ws.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    std::fs::create_dir_all(rust_ws.path().join("src")).unwrap();
    std::fs::write(rust_ws.path().join("src/main.rs"), "fn main() {}").unwrap();
    let rust_best = registry
        .select_best(rust_ws.path(), Some(Path::new("src/main.rs")), None)
        .expect("rust discovery");
    assert_eq!(rust_best.adapter.name, "codelldb");
    assert!(rust_best.matched_extension);
    assert!(
        rust_best
            .matched_root_markers
            .contains(&"Cargo.toml".to_owned())
    );

    // 2. Go package directory with `go.mod` prioritizes directory-capable `delve`.
    let go_ws = tempfile::tempdir().expect("go tempdir");
    std::fs::write(go_ws.path().join("go.mod"), "module example.com/app\n").unwrap();
    let pkg_dir = go_ws.path().join("cmd/server");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    let go_best = registry
        .select_best(go_ws.path(), Some(Path::new("cmd/server")), None)
        .expect("go discovery");
    assert_eq!(go_best.adapter.name, "delve");
    assert!(go_best.adapter.accepts_directory_program);
    assert!(go_best.matched_root_markers.contains(&"go.mod".to_owned()));

    // 3. C# glob root marker (`*.sln`) + `.cs` file -> `netcoredbg`.
    let dotnet_ws = tempfile::tempdir().expect("dotnet tempdir");
    std::fs::write(dotnet_ws.path().join("Sample.sln"), "").unwrap();
    std::fs::write(dotnet_ws.path().join("Program.cs"), "").unwrap();
    let dotnet_best = registry
        .select_best(dotnet_ws.path(), Some(Path::new("Program.cs")), None)
        .expect("dotnet discovery");
    assert_eq!(dotnet_best.adapter.name, "netcoredbg");
    assert!(
        dotnet_best
            .matched_root_markers
            .contains(&"*.sln".to_owned())
    );

    // 4. Python, TypeScript, Java, Ruby, PHP, Bash, Perl language/extension discovery.
    let lang_cases = [
        ("pyproject.toml", "app.py", "debugpy"),
        ("tsconfig.json", "index.ts", "js-debug"),
        ("pom.xml", "Main.java", "java-debug"),
        ("Gemfile", "server.rb", "ruby-debug"),
        ("composer.json", "index.php", "php-debug"),
        ("cpanfile", "tool.pl", "perl-debug"),
    ];
    for (marker, file, expected_adapter) in lang_cases {
        let ws = tempfile::tempdir().expect("lang tempdir");
        std::fs::write(ws.path().join(marker), "").unwrap();
        std::fs::write(ws.path().join(file), "").unwrap();
        let best = registry
            .select_best(ws.path(), Some(Path::new(file)), None)
            .unwrap_or_else(|| panic!("expected match for {file}"));
        assert_eq!(best.adapter.name, expected_adapter, "for {file}");
    }

    let bash_ws = tempfile::tempdir().expect("bash tempdir");
    std::fs::write(bash_ws.path().join("deploy.sh"), "#!/bin/sh\n").unwrap();
    assert_eq!(
        registry
            .select_best(bash_ws.path(), Some(Path::new("deploy.sh")), None)
            .expect("bash discovery")
            .adapter
            .name,
        "bashdb"
    );

    // 5. Root-marker traversal NEVER escapes `workspace_root`.
    let outer = tempfile::tempdir().expect("outer tempdir");
    std::fs::write(outer.path().join("Cargo.toml"), "[package]\n").unwrap();
    let inner_ws = outer.path().join("isolated_ws");
    std::fs::create_dir_all(&inner_ws).unwrap();
    let inner_matches = registry.discover(&inner_ws, None, None);
    assert!(
        inner_matches.is_empty(),
        "markers outside workspace_root must not leak into discovery: {inner_matches:?}"
    );

    // 6. Registry enforces `MAX_REGISTERED_ADAPTERS` bound (`CS-37`).
    let mut bounded = DapAdapterRegistry::builtin();
    for idx in bounded.len()..MAX_REGISTERED_ADAPTERS {
        bounded
            .register(BuiltinDapAdapter {
                name: format!("custom-adapter-{idx}"),
                command: "mock".to_owned(),
                args: Vec::new(),
                transport: DapTransportKind::Stdio,
                languages: Vec::new(),
                file_types: Vec::new(),
                root_markers: Vec::new(),
                aliases: Vec::new(),
                accepts_directory_program: false,
            })
            .expect("within registry bound");
    }
    let overflow = bounded
        .register(BuiltinDapAdapter {
            name: "overflow-adapter".to_owned(),
            command: "mock".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: Vec::new(),
            file_types: Vec::new(),
            root_markers: Vec::new(),
            aliases: Vec::new(),
            accepts_directory_program: false,
        })
        .expect_err("registry must reject registrations past MAX_REGISTERED_ADAPTERS");
    assert!(matches!(overflow, DapError::InvalidArgument(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn start_debugging_child_session_tree_works_over_unix_domain_socket() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let caller = SessionId::new(514);

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");

    mgr.launch_with_transport(
        caller,
        DapLaunchRequest {
            dap_session_id: Some("uds-root".to_owned()),
            adapter_name: "delve".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
        DapTransport::unix_socket_spawn(None),
    )
    .await
    .expect("launch UDS root");

    let (root_snap, resp) = mgr
        .custom_request(
            caller,
            Some("uds-root"),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "uds-child" }
            })),
        )
        .await
        .expect("trigger UDS child startDebugging");
    assert_eq!(resp["accepted"], true, "{resp:?}");
    assert_eq!(root_snap.child_session_ids.len(), 1);
    assert_eq!(mgr.list_sessions(caller).await.len(), 2);

    mgr.disconnect(caller, Some("uds-root"), true)
        .await
        .expect("disconnect UDS root");
    assert_eq!(
        mgr.list_sessions(caller).await,
        [] as [oms_tool_dap::DapSessionSummary; 0]
    );
}

#[tokio::test]
async fn dap_tool_launches_tcp_transport_adapter_and_renders_child_sessions_in_sessions_action() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let session = SessionId::new(515);

    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(DebugAdapter {
                name: "js-debug".to_owned(),
                program: mock_dap_adapter_bin(),
                args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
                languages: vec!["javascript".to_owned()],
                execution_mode: DapExecutionMode::CleanEnvProcess,
                env: None,
            })
            .with_adapter_transport("js-debug", DapTransport::tcp_spawn_loopback()),
    );

    run_tool(
        &tool,
        session,
        json!({
            "action": "launch",
            "session_id": "tool-tcp-root",
            "adapter": "js-debug",
            "program": "app",
            "stop_on_entry": true
        }),
    )
    .await
    .expect("launch TCP adapter via DapTool");

    let spawned = run_tool(
        &tool,
        session,
        json!({
            "action": "custom_request",
            "session_id": "tool-tcp-root",
            "command": "triggerStartDebugging",
            "arguments": {
                "request": "attach",
                "configuration": { "name": "worker" }
            }
        }),
    )
    .await
    .expect("spawn child via DapTool");
    assert_eq!(spawned.details_json["customBody"]["accepted"], true);

    let listed = run_tool(&tool, session, json!({ "action": "sessions" }))
        .await
        .expect("sessions");
    let text = text_of(&listed);
    assert!(text.contains("children=1"), "got:\n{text}");
    assert!(text.contains("parent=tool-tcp-root"), "got:\n{text}");

    run_tool(
        &tool,
        session,
        json!({ "action": "terminate", "session_id": "tool-tcp-root" }),
    )
    .await
    .expect("terminate root and child");

    let after = run_tool(&tool, session, json!({ "action": "sessions" }))
        .await
        .expect("sessions after terminate");
    assert_eq!(text_of(&after), "No debug sessions.");
}

#[tokio::test]
async fn confined_socket_transports_enforce_principal_policies_and_revocation_covers_children() {
    use oms_confinement::ConfinementPolicy;
    use oms_contracts::AuthorizationDomain;
    use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
    use oms_tool_dap::{DapAdapterPrincipal, DapClient};

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");
    let scope = ResourceScope::Single(77);
    let session = SessionId::new(516);

    // 1. Principal lacking `network_connect` is rejected fail-closed by `spawn_tcp_confined`.
    let mut no_net_flags = CapFlags::empty();
    no_net_flags.fs_read = true;
    no_net_flags.process_spawn = true;
    no_net_flags.delegate = true;
    let no_net_caps = CapabilitySet {
        flags: no_net_flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    };
    let no_net_principal = Arc::new(
        DapAdapterPrincipal::attenuate(
            "confined-tcp",
            session,
            AuthorizationDomain::new("dap-confined-tcp-deny").unwrap(),
            no_net_caps,
            no_net_caps,
        )
        .expect("attenuate no-net principal"),
    );
    let policy = ConfinementPolicy::new(mock_dap_adapter_bin(), "dap-confined-tcp-deny");
    let err = DapClient::spawn_tcp_confined(
        "confined-tcp",
        no_net_principal,
        policy,
        &["--tcp-port".to_owned(), "${port}".to_owned()],
        "127.0.0.1",
        None,
        false,
        DapClientConfig::for_workspace(tmp.path()),
    )
    .await
    .err()
    .expect("spawn_tcp_confined without network_connect must fail closed");
    assert!(
        matches!(err, DapError::InvalidPolicy { .. }),
        "expected InvalidPolicy, got {err:?}"
    );

    // 2. Revoking parent principal kills TCP adapter AND blocks child session requests!
    let mut full_flags = CapFlags::empty();
    full_flags.fs_read = true;
    full_flags.fs_write = true;
    full_flags.process_spawn = true;
    full_flags.network_connect = true;
    full_flags.delegate = true;
    let full_caps = CapabilitySet {
        flags: full_flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    };
    let principal = Arc::new(
        DapAdapterPrincipal::attenuate(
            "revocable-tcp-tree",
            session,
            AuthorizationDomain::new("dap-tcp-tree-revoke").unwrap(),
            full_caps,
            full_caps,
        )
        .expect("attenuate full principal"),
    );

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");

    mgr.launch_with_transport(
        session,
        DapLaunchRequest {
            dap_session_id: Some("rev-tcp-root".to_owned()),
            adapter_name: "js-debug".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: vec!["--tcp-port".to_owned(), "${port}".to_owned()],
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: Some(Arc::clone(&principal)),
            runtime: None,
        },
        DapTransport::tcp_spawn_loopback(),
    )
    .await
    .expect("launch revocable TCP root");

    let root_pid = mgr
        .adapter_pid(session, Some("rev-tcp-root"))
        .await
        .expect("pid")
        .expect("root pid");

    let (root_snap, resp) = mgr
        .custom_request(
            session,
            Some("rev-tcp-root"),
            "triggerStartDebugging",
            Some(json!({
                "request": "attach",
                "configuration": { "name": "rev-child" }
            })),
        )
        .await
        .expect("spawn revocable child");
    assert_eq!(resp["accepted"], true);
    let child_id = root_snap.child_session_ids[0].clone();

    principal.revoke_parent().await.expect("revoke parent");
    assert!(wait_until_pid_gone(root_pid).await);

    for sid in ["rev-tcp-root", child_id.as_str()] {
        let after_revoke = mgr
            .threads(session, Some(sid))
            .await
            .expect_err("requests on revoked tree session must fail closed");
        assert!(
            matches!(after_revoke, DapError::Revoked { .. }),
            "expected Revoked for {sid}, got {after_revoke:?}"
        );
    }

    mgr.shutdown_all().await;
}
