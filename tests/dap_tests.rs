//! Integration & security tests for `oms-tool-dap`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).

#![forbid(unsafe_code)]
#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use oms_confinement::{
    ConfinementPolicy, probe_confinement_support, process_is_running, spawn_confined,
};
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock,
    ContractSlot, FsConstraints, LogicalCallId, ModuleId, ModuleManifest, ModuleTransport,
    MountMode, PublisherId, ResourceHandleId, SchedulingClass, SessionId, SpeculationClass,
    ToolInvocation, ToolOutput, TrustClass, TurnId,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_dap::{
    DAP_TOOL_ID, DEBUG_READONLY_ACTIONS, DapAdapterPrincipal, DapClient, DapClientConfig, DapError,
    DapEvaluateContext, DapExecutionMode, DapLaunchRequest, DapSessionManager, DapSessionStatus,
    DapTool, DapToolConfig, DebugAction, DebugAdapter, MODULE_ID,
    authorize_debug_action_with_kernel, classify_debug_action, is_readonly_action_name,
    module_manifest_toml, read_dap_frame,
};
use oms_wire::{WireDeadlines, WireLimits};
use tokio::io::BufReader;

fn mock_dap_adapter_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_dap_adapter"))
}

fn dap_rpc_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-dap"))
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in dap test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    session_id: SessionId,
    call_id: u64,
    args: serde_json::Value,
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

fn full_debug_parent_caps(scope: ResourceScope) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.process_spawn = true;
    flags.delegate = true;
    CapabilitySet {
        flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    }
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

/// The sandbox of Windows cannot give an adapter access to the workspace.
const ADAPTER_MODE: DapExecutionMode = if cfg!(windows) {
    DapExecutionMode::CleanEnvProcess
} else {
    DapExecutionMode::OsConfined
};

// ============================================================================
// TEST 1: Live Confined Stdio Round-Trip Against `oms_mock_dap_adapter`
// ============================================================================

#[tokio::test]
async fn test_1_live_stdio_dap_roundtrip_launch_breakpoint_inspect_eval_continue_disconnect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin_dir = tmp.path().join("bin");
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    std::fs::write(bin_dir.join("my_app"), b"ELF-stub").expect("write app");
    std::fs::write(
        src_dir.join("main.rs"),
        "fn main() {\n    compute_target();\n}\n",
    )
    .expect("write main.rs");

    let oms_session = SessionId::new(1);
    let scope = ResourceScope::Single(10);
    let auth_domain = AuthorizationDomain::new("dap-test-1").unwrap();
    let principal = Arc::new(
        DapAdapterPrincipal::attenuate(
            "mock-lldb",
            oms_session,
            auth_domain,
            full_debug_parent_caps(scope),
            full_debug_parent_caps(scope),
        )
        .expect("attenuate DAP principal"),
    );

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        ADAPTER_MODE,
    )
    .expect("create DapSessionManager");

    // 1. launch
    let launch_snap = mgr
        .launch(
            oms_session,
            DapLaunchRequest {
                dap_session_id: Some("debug-1".to_owned()),
                adapter_name: "mock-lldb".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: Vec::new(),
                program: "bin/my_app".to_owned(),
                program_args: vec!["--verbose".to_owned()],
                cwd: None,
                stop_on_entry: false,
                accepts_directory_program: false,
                principal: Some(Arc::clone(&principal)),
                runtime: None,
            },
        )
        .await
        .expect("launch confined DAP session");
    assert_eq!(launch_snap.session_id, "debug-1");
    let adapter_pid = mgr
        .adapter_pid(oms_session, Some("debug-1"))
        .await
        .unwrap()
        .expect("adapter pid");
    assert!(process_is_running(adapter_pid));

    // 2. set_breakpoint (+ instruction breakpoint)
    let (_bp_snap, bp_path, bps) = mgr
        .set_breakpoint(oms_session, Some("debug-1"), "src/main.rs", 24, None, None)
        .await
        .expect("set_breakpoint");
    assert!(bp_path.ends_with("src/main.rs"));
    assert_eq!(bps.len(), 1);
    assert!(bps[0].verified);
    assert_eq!(bps[0].line, 24);

    let (_ibp_snap, ibps) = mgr
        .set_instruction_breakpoint(
            oms_session,
            Some("debug-1"),
            "0x401000".to_owned(),
            None,
            None,
            None,
        )
        .await
        .expect("set_instruction_breakpoint");
    assert_eq!(ibps.len(), 1);
    assert!(ibps[0].verified);

    // 3. continue -> hits breakpoint (`stopped` event buffered!)
    let hit = mgr
        .continue_exec(oms_session, Some("debug-1"), None, Duration::from_secs(3))
        .await
        .expect("continue to breakpoint");
    assert!(!hit.timed_out);
    assert_eq!(hit.state, DapSessionStatus::Stopped);
    assert_eq!(hit.snapshot.stop_reason.as_deref(), Some("breakpoint"));
    assert_eq!(hit.snapshot.hit_breakpoint_ids, vec![1]);

    // Verify buffered events captured `initialized`, `breakpoint`, `output`, `stopped`!
    let events = mgr
        .buffered_events(oms_session, Some("debug-1"))
        .await
        .expect("buffered_events");
    assert!(events.iter().any(|event| event.event == "initialized"));
    assert!(events.iter().any(|event| event.event == "breakpoint"));
    assert!(events.iter().any(|event| event.event == "output"));
    assert!(events.iter().any(|event| event.event == "stopped"));

    // 4. threads
    let (_t_snap, threads) = mgr
        .threads(oms_session, Some("debug-1"))
        .await
        .expect("threads");
    assert_eq!(threads.len(), 2);
    assert_eq!(threads[0].name, "main");

    // 5. stack_trace
    let (_st_snap, frames) = mgr
        .stack_trace(oms_session, Some("debug-1"), Some(1), Some(10))
        .await
        .expect("stack_trace");
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].name, "compute_target");
    assert_eq!(frames[0].line, 24);

    // 6. scopes
    let (_sc_snap, scopes) = mgr
        .scopes(oms_session, Some("debug-1"), frames[0].id)
        .await
        .expect("scopes");
    assert_eq!(scopes.len(), 2);
    assert_eq!(scopes[0].name, "Locals");

    // 7. variables
    let (_var_snap, vars) = mgr
        .variables(oms_session, Some("debug-1"), scopes[0].variables_reference)
        .await
        .expect("variables");
    assert_eq!(vars.len(), 2);
    assert_eq!(vars[0].name, "counter");
    assert_eq!(vars[0].value, "42");

    // 8. evaluate (watch & repl) + disassemble + read_memory + loaded_sources + modules
    let (_ev_snap, eval_watch) = mgr
        .evaluate(
            oms_session,
            Some("debug-1"),
            "counter + 1",
            DapEvaluateContext::Watch,
            Some(frames[0].id),
        )
        .await
        .expect("evaluate watch");
    assert_eq!(eval_watch.result, "43");

    let (_ev_snap2, eval_repl) = mgr
        .evaluate(
            oms_session,
            Some("debug-1"),
            "info registers",
            DapEvaluateContext::Repl,
            Some(frames[0].id),
        )
        .await
        .expect("evaluate repl");
    assert!(eval_repl.result.contains("[repl] info registers"));

    let (_, disasm) = mgr
        .disassemble(
            oms_session,
            Some("debug-1"),
            "0x401000",
            4,
            None,
            None,
            Some(true),
        )
        .await
        .expect("disassemble");
    assert_eq!(disasm.len(), 1);
    assert_eq!(disasm[0].instruction, "push rbp");

    let (_, mem) = mgr
        .read_memory(oms_session, Some("debug-1"), "0x7fff0000", 8, None)
        .await
        .expect("read_memory");
    assert_eq!(mem.data.as_deref(), Some("T01TX0RBQCE="));

    let (_, sources) = mgr
        .loaded_sources(oms_session, Some("debug-1"))
        .await
        .expect("loaded_sources");
    assert_eq!(sources.len(), 1);

    let (_, modules) = mgr
        .modules(oms_session, Some("debug-1"), None, None)
        .await
        .expect("modules");
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].name, "app");

    // 9. step_over advances line 24 -> 25
    let stepped = mgr
        .step_over(
            oms_session,
            Some("debug-1"),
            Some(1),
            Duration::from_secs(3),
        )
        .await
        .expect("step_over");
    assert_eq!(stepped.state, DapSessionStatus::Stopped);
    let (_, frames_after_step) = mgr
        .stack_trace(oms_session, Some("debug-1"), Some(1), Some(5))
        .await
        .expect("stack_trace after step");
    assert_eq!(frames_after_step[0].line, 25);

    // 10. continue -> program runs to completion (`terminated`, exitCode = 0)
    let done = mgr
        .continue_exec(
            oms_session,
            Some("debug-1"),
            Some(1),
            Duration::from_secs(3),
        )
        .await
        .expect("continue to completion");
    assert_eq!(done.state, DapSessionStatus::Terminated);
    assert_eq!(done.snapshot.exit_code, Some(0));

    let (_, output_text, output_truncated) = mgr
        .output(oms_session, Some("debug-1"))
        .await
        .expect("output");
    assert!(!output_truncated);
    assert!(output_text.contains("hitting breakpoint"));
    assert!(output_text.contains("finished with answer=42"));

    // 11. disconnect -> cleanly terminates & reaps adapter subprocess!
    mgr.disconnect(oms_session, Some("debug-1"), true)
        .await
        .expect("disconnect");
    assert!(
        wait_until_pid_gone(adapter_pid).await,
        "confined DAP adapter PID {adapter_pid} must be reaped after disconnect"
    );
    assert_eq!(
        mgr.list_sessions(oms_session).await,
        [] as [oms_tool_dap::DapSessionSummary; 0]
    );
}

// ============================================================================
// TEST 2: Action Classifier & `oms-kernel` Read-Only vs Exec/Critical Enforcement
// ============================================================================

#[tokio::test]
async fn test_2_action_classifier_and_oms_kernel_capability_admission() {
    // 1. Verify exact `DEBUG_READONLY_ACTIONS` set matches upstream `debug.ts`!
    assert_eq!(DEBUG_READONLY_ACTIONS.len(), 10);
    let readonly_enums = [
        DebugAction::Sessions,
        DebugAction::Threads,
        DebugAction::StackTrace,
        DebugAction::Scopes,
        DebugAction::Variables,
        DebugAction::Disassemble,
        DebugAction::ReadMemory,
        DebugAction::LoadedSources,
        DebugAction::Modules,
        DebugAction::Output,
    ];
    for action in readonly_enums {
        assert!(is_readonly_action_name(action.as_str()));
        let classification = classify_debug_action(action, None);
        assert!(classification.is_read_only);
        assert_eq!(classification.scheduling_class, SchedulingClass::Read);
        assert_eq!(classification.approval_severity, ApprovalSeverity::Low);
        assert!(!classification.requires_debug_control);
    }

    // 2. Verify `attach` is `SchedulingClass::Exec` + `ApprovalSeverity::Critical`!
    let attach_c = classify_debug_action(DebugAction::Attach, None);
    assert!(!attach_c.is_read_only);
    assert_eq!(attach_c.scheduling_class, SchedulingClass::Exec);
    assert_eq!(attach_c.approval_severity, ApprovalSeverity::Critical);
    assert!(attach_c.requires_debug_control);

    // 3. Verify `evaluate`: `watch` is Read/Low, whereas `repl` (and default None) is Exec/High!
    let eval_watch = classify_debug_action(DebugAction::Evaluate, Some(DapEvaluateContext::Watch));
    assert!(eval_watch.is_read_only);
    assert_eq!(eval_watch.scheduling_class, SchedulingClass::Read);
    assert!(!eval_watch.requires_debug_control);

    for repl_opt in [None, Some(DapEvaluateContext::Repl)] {
        let eval_repl = classify_debug_action(DebugAction::Evaluate, repl_opt);
        assert!(!eval_repl.is_read_only);
        assert_eq!(eval_repl.scheduling_class, SchedulingClass::Exec);
        assert_eq!(eval_repl.approval_severity, ApprovalSeverity::High);
        assert!(eval_repl.requires_debug_control);
    }

    // 4. Verify all other mutating/exec actions require `SchedulingClass::Exec` + `ApprovalSeverity::High`!
    let exec_actions = [
        DebugAction::Launch,
        DebugAction::SetBreakpoint,
        DebugAction::RemoveBreakpoint,
        DebugAction::SetInstructionBreakpoint,
        DebugAction::Continue,
        DebugAction::StepOver,
        DebugAction::StepIn,
        DebugAction::StepOut,
        DebugAction::Pause,
        DebugAction::Disconnect,
        DebugAction::Terminate,
    ];
    for action in exec_actions {
        assert!(!is_readonly_action_name(action.as_str()));
        let classification = classify_debug_action(action, None);
        assert!(!classification.is_read_only);
        assert_eq!(classification.scheduling_class, SchedulingClass::Exec);
        assert_eq!(classification.approval_severity, ApprovalSeverity::High);
        assert!(classification.requires_debug_control);
    }

    // 5. Test `oms-kernel` capability check + live `DapTool` execution under Read-Only grant!
    let scope = ResourceScope::Single(42);
    let mut readonly_flags = CapFlags::empty();
    readonly_flags.fs_read = true;
    let readonly_set = CapabilitySet {
        flags: readonly_flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    };
    let readonly_layers = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: readonly_set,
        parent: CapabilitySet::unbounded(),
        invocation: readonly_set,
    };

    // Kernel check directly:
    assert!(
        authorize_debug_action_with_kernel(
            &classify_debug_action(DebugAction::StackTrace, None),
            &readonly_layers,
            scope
        )
        .is_ok()
    );
    assert!(
        authorize_debug_action_with_kernel(
            &classify_debug_action(DebugAction::Variables, None),
            &readonly_layers,
            scope
        )
        .is_ok()
    );
    assert!(
        authorize_debug_action_with_kernel(
            &classify_debug_action(DebugAction::Attach, None),
            &readonly_layers,
            scope
        )
        .is_err()
    );
    assert!(
        authorize_debug_action_with_kernel(
            &classify_debug_action(DebugAction::Launch, None),
            &readonly_layers,
            scope
        )
        .is_err()
    );
    assert!(
        authorize_debug_action_with_kernel(
            &classify_debug_action(DebugAction::Evaluate, Some(DapEvaluateContext::Repl)),
            &readonly_layers,
            scope
        )
        .is_err()
    );

    // Live `DapTool` check with an already-paused debug session:
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let oms_session = SessionId::new(2);
    let principal = DapAdapterPrincipal::attenuate(
        "mock",
        oms_session,
        AuthorizationDomain::new("dap-test-2").unwrap(),
        full_debug_parent_caps(scope),
        full_debug_parent_caps(scope),
    )
    .expect("attenuate DAP principal");
    let mgr = Arc::new(
        DapSessionManager::new(
            tmp.path(),
            DapClientConfig::for_workspace(tmp.path()),
            ADAPTER_MODE,
        )
        .unwrap(),
    );
    mgr.launch(
        oms_session,
        DapLaunchRequest {
            dap_session_id: Some("ro-sess".to_owned()),
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: Some(Arc::new(principal)),
            runtime: None,
        },
    )
    .await
    .expect("pre-launch stopped session");

    let readonly_tool = DapTool::with_session_manager(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("mock", mock_dap_adapter_bin(), std::iter::empty::<String>())
            .with_authority_layers(readonly_layers, scope),
        Arc::clone(&mgr),
    );

    let readonly_grant = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }];

    // Read-only `stack_trace`, `variables`, and `evaluate(watch)` SUCCEED!
    let st_out = readonly_tool
        .execute(
            make_invocation(
                oms_session,
                1,
                serde_json::json!({ "action": "stack_trace" }),
                readonly_grant.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("read-only stack_trace must be admitted");
    assert!(!st_out.is_error);
    assert_eq!(st_out.details_json["read_only"], true);

    let var_out = readonly_tool
        .execute(
            make_invocation(
                oms_session,
                2,
                serde_json::json!({ "action": "variables", "variable_ref": 200 }),
                readonly_grant.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("read-only variables must be admitted");
    assert!(!var_out.is_error);

    let watch_out = readonly_tool
        .execute(
            make_invocation(
                oms_session,
                3,
                serde_json::json!({
                    "action": "evaluate",
                    "expression": "counter + 1",
                    "context": "watch"
                }),
                readonly_grant.clone(),
            ),
            make_ctx(3),
        )
        .await;
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        let watch_out = watch_out.expect("evaluate(watch) must be admitted under read-only grant");
        assert_eq!(watch_out.details_json["evaluation"]["result"], "43");
    } else {
        assert!(matches!(watch_out, Err(SdkError::CapabilityDenied(_))));
    }

    // Mutating / Exec actions (`attach`, `launch`, `evaluate(repl)`, `continue`) FAIL CLOSED!
    for denied_args in [
        serde_json::json!({ "action": "attach", "pid": 1234 }),
        serde_json::json!({ "action": "launch", "program": "app" }),
        serde_json::json!({ "action": "evaluate", "expression": "call exit(0)", "context": "repl" }),
        serde_json::json!({ "action": "evaluate", "expression": "default_is_repl" }),
        serde_json::json!({ "action": "continue" }),
    ] {
        let err = readonly_tool
            .execute(
                make_invocation(oms_session, 9, denied_args.clone(), readonly_grant.clone()),
                make_ctx(9),
            )
            .await
            .expect_err(&format!(
                "{denied_args} MUST be denied under read-only grant"
            ));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for {denied_args}, got {err:?}"
        );
    }

    mgr.shutdown_all().await;
}

// ============================================================================
// TEST 3: Outside-Workspace `launch.program` and Breakpoint Paths Rejected
// ============================================================================

#[tokio::test]
async fn test_3_outside_workspace_launch_program_and_breakpoint_paths_rejected_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)] // Making a link needs a privilege on Windows.
    std::os::unix::fs::symlink(std::env::temp_dir(), tmp.path().join("escape_link"))
        .expect("create a link that leaves the workspace");
    std::fs::write(tmp.path().join("good_app"), b"bin").unwrap();

    let oms_session = SessionId::new(3);
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .unwrap();

    // 1. Outside-workspace `launch.program` rejected BEFORE spawning any adapter!
    for bad_program in [
        "/etc/passwd",
        "../outside_bin",
        "sub/../../outside_bin",
        "~/.bashrc",
        #[cfg(unix)]
        "escape_link/evil_bin",
        #[cfg(windows)]
        "C:/Windows/win.ini",
    ] {
        let err = mgr
            .launch(
                oms_session,
                DapLaunchRequest {
                    dap_session_id: None,
                    adapter_name: "mock".to_owned(),
                    adapter_program: mock_dap_adapter_bin(),
                    adapter_args: Vec::new(),
                    program: bad_program.to_owned(),
                    program_args: Vec::new(),
                    cwd: None,
                    stop_on_entry: false,
                    accepts_directory_program: false,
                    principal: None,
                    runtime: None,
                },
            )
            .await
            .expect_err(&format!("launch.program `{bad_program}` must fail closed"));
        assert!(
            matches!(err, DapError::OutsideWorkspace { .. }),
            "expected OutsideWorkspace for `{bad_program}`, got {err:?}"
        );
    }
    assert!(
        mgr.list_sessions(oms_session).await.is_empty(),
        "rejected launches must never register a session"
    );

    // 2. Launch a valid session, then verify outside-workspace breakpoint source paths fail closed!
    mgr.launch(
        oms_session,
        DapLaunchRequest {
            dap_session_id: Some("valid-1".to_owned()),
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "good_app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
    )
    .await
    .expect("valid launch");

    for bad_bp_file in [
        "/etc/passwd",
        "../escape.c",
        "~/.gdbinit",
        #[cfg(unix)]
        "escape_link/evil_bin",
        #[cfg(windows)]
        "C:/Windows/win.ini",
    ] {
        let err = mgr
            .set_breakpoint(oms_session, Some("valid-1"), bad_bp_file, 10, None, None)
            .await
            .expect_err(&format!("breakpoint file `{bad_bp_file}` must fail closed"));
        assert!(matches!(err, DapError::OutsideWorkspace { .. }));
    }

    mgr.shutdown_all().await;
}

// ============================================================================
// TEST 4: Multi-Session Registry, Cross-Session Isolation, & Bounded Output Ring
// ============================================================================

#[tokio::test]
async fn test_4_multi_session_registry_bounded_output_ring_and_cross_session_isolation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app_a"), b"bin").unwrap();
    std::fs::write(tmp.path().join("app_b"), b"bin").unwrap();

    let mut cfg = DapClientConfig::for_workspace(tmp.path());
    cfg.max_output_bytes = 512; // Small 512-byte ring cap to verify eviction & truncation!

    let mgr = DapSessionManager::new(tmp.path(), cfg, DapExecutionMode::CleanEnvProcess).unwrap();

    let owner_1 = SessionId::new(100);
    let owner_2 = SessionId::new(200);

    // Launch two concurrent debug sessions for owner_1 + one for owner_2.
    mgr.launch(
        owner_1,
        DapLaunchRequest {
            dap_session_id: Some("sess-alpha".to_owned()),
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app_a".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
    )
    .await
    .unwrap();

    mgr.launch(
        owner_1,
        DapLaunchRequest {
            dap_session_id: Some("sess-beta".to_owned()),
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app_b".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(mgr.list_sessions(owner_1).await.len(), 2);
    assert_eq!(
        mgr.list_sessions(owner_2).await,
        [] as [oms_tool_dap::DapSessionSummary; 0]
    );

    // Cross-OMS-session access to `sess-alpha` from `owner_2` MUST fail closed!
    let cross_err = mgr
        .threads(owner_2, Some("sess-alpha"))
        .await
        .expect_err("cross-session access must fail closed");
    assert!(matches!(cross_err, DapError::SessionMismatch { .. }));

    // Trigger 2,560 bytes of output on `sess-alpha` and verify 512-byte ring cap!
    mgr.evaluate(
        owner_1,
        Some("sess-alpha"),
        "emit_flood_output",
        DapEvaluateContext::Repl,
        None,
    )
    .await
    .expect("trigger flood output");

    let (snap_alpha, out_alpha, truncated_alpha) = mgr
        .output(owner_1, Some("sess-alpha"))
        .await
        .expect("read bounded output");
    assert!(truncated_alpha, "ring buffer must report truncated=true");
    assert!(
        out_alpha.len() <= 512,
        "buffered output length ({}) must be <= 512",
        out_alpha.len()
    );
    assert!(snap_alpha.output_bytes >= 2560);

    // `sess-beta` output remains untouched!
    let (_, _, truncated_beta) = mgr.output(owner_1, Some("sess-beta")).await.unwrap();
    assert!(!truncated_beta);

    mgr.shutdown_all().await;
}

// ============================================================================
// TEST 5: DAP `Content-Length` Oversize Frame Rejected Pre-Allocation
// ============================================================================

#[tokio::test]
async fn test_5_dap_oversize_content_length_frame_rejected_pre_allocation() {
    let huge_dap =
        b"Content-Length: 1099511627776\r\n\r\n{\"seq\":1,\"type\":\"event\",\"event\":\"output\"}";
    let mut reader = BufReader::new(&huge_dap[..]);
    let err = read_dap_frame(&mut reader, 16 * 1024, 16 * 1024 * 1024)
        .await
        .expect_err("1 TiB Content-Length header must fail closed before allocation");
    assert!(matches!(
        err,
        DapError::FrameTooLarge {
            content_length: 1_099_511_627_776,
            max_frame_bytes: 16_777_216
        }
    ));
}

// ============================================================================
// TEST 6: Transitive Adapter Capability Attenuation & Revocation `kill_tree`
// ============================================================================

#[tokio::test]
async fn test_6_transitive_adapter_attenuation_and_parent_revocation_kills_adapter() {
    let oms_session = SessionId::new(66);
    let scope = ResourceScope::Single(88);
    let auth_domain = AuthorizationDomain::new("dap-revoke-test-6").unwrap();

    // Parent lacking `process_spawn` cannot delegate to a DAP adapter!
    let mut parent_no_spawn = full_debug_parent_caps(scope);
    parent_no_spawn.flags.process_spawn = false;
    let err = DapAdapterPrincipal::attenuate(
        "escalating-dap",
        oms_session,
        auth_domain.clone(),
        parent_no_spawn,
        full_debug_parent_caps(scope),
    )
    .expect_err("ungranted ProcessSpawn must fail closed");
    assert!(matches!(err, DapError::AuthorityAmplification { .. }));

    // Live confined spawn + `revoke_parent()` kills adapter immediately!
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();

    let principal = Arc::new(
        DapAdapterPrincipal::attenuate(
            "revocable-dap",
            oms_session,
            auth_domain,
            full_debug_parent_caps(scope),
            full_debug_parent_caps(scope),
        )
        .unwrap(),
    );

    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        ADAPTER_MODE,
    )
    .unwrap();

    mgr.launch(
        oms_session,
        DapLaunchRequest {
            dap_session_id: Some("rev-1".to_owned()),
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: Vec::new(),
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: Some(Arc::clone(&principal)),
            runtime: None,
        },
    )
    .await
    .expect("launch confined session");

    let pid = mgr
        .adapter_pid(oms_session, Some("rev-1"))
        .await
        .unwrap()
        .unwrap();
    assert!(process_is_running(pid));

    let statuses = principal.revoke_parent().await.expect("revoke_parent");
    assert_eq!(statuses.len(), 1);
    assert!(wait_until_pid_gone(pid).await);

    let err_after = mgr
        .threads(oms_session, Some("rev-1"))
        .await
        .expect_err("DAP requests after parent revocation must fail closed");
    assert!(matches!(err_after, DapError::Revoked { .. }));
}

#[test]
fn confinement_policy_with_write_access_requires_granted_fs_write() {
    let scope = ResourceScope::Single(89);
    let auth_domain = AuthorizationDomain::new("dap-write-policy").unwrap();
    let read_only_caps = full_debug_parent_caps(scope);
    let mut write_caps = read_only_caps;
    write_caps.flags.fs_write = true;
    let policy = ConfinementPolicy::new(mock_dap_adapter_bin(), auth_domain.as_str())
        .with_read_write_path("/workspace");

    let read_only = DapAdapterPrincipal::attenuate(
        "read-only-dap",
        SessionId::new(67),
        auth_domain.clone(),
        read_only_caps,
        read_only_caps,
    )
    .unwrap();
    let err = read_only
        .validate_confinement_policy(&policy)
        .expect_err("a principal without fs_write must not get writable paths");
    assert!(matches!(&err, DapError::InvalidPolicy { reason, .. } if reason.contains("fs_write")));

    let writable = DapAdapterPrincipal::attenuate(
        "writable-dap",
        SessionId::new(67),
        auth_domain,
        write_caps,
        write_caps,
    )
    .unwrap();
    writable
        .validate_confinement_policy(&policy)
        .expect("a principal with fs_write may get writable paths");
}

// ============================================================================
// TEST 7: Manifest Validation & Zero-Capability Confined `oms-store` Handshake
// ============================================================================

#[tokio::test]
async fn test_7_manifest_validation_and_zero_cap_confined_store_handshake() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);

    let roundtrip = manifest.to_toml_string().expect("serialize manifest");
    assert_eq!(
        manifest,
        ModuleManifest::from_toml_str(&roundtrip).expect("reparse manifest")
    );

    if cfg!(windows) && std::env::var_os("CI").is_none() && probe_confinement_support().is_err() {
        return; // Wine has no sandbox. The machines that run CI must have one.
    }

    // Exact `oms-store` Step 7 zero-FS Landlock + seccomp handshake smoke test!
    let policy = ConfinementPolicy::new(dap_rpc_server_bin(), "oms-store-smoke:oms/tool-dap")
        .with_allow_network(false)
        .with_allow_subprocess(false);
    assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
    assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);

    let mut child =
        spawn_confined(&policy, std::iter::empty::<&str>()).expect("spawn confined oms-tool-dap");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-store-smoke-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::connect(
        child.take_stdout().expect("piped stdout"),
        child.take_stdin().expect("piped stdin"),
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in dap test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("confined zero-FS Protobuf RPC handshake must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);
    let tools = client.list_tools().await.expect("tool.list must succeed");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, DAP_TOOL_ID);
    assert_eq!(tools[0].scheduling_class, SchedulingClass::Exec);
    assert_eq!(tools[0].mount_mode, MountMode::LazyXdev);
    assert_eq!(tools[0].speculation_class, SpeculationClass::None);

    client.shutdown();
    drop(client);
    let _ = child.kill_tree().await;
}

// ============================================================================
// TEST 8: Protobuf RPC Stdio Server End-to-End Debug Session Round-Trip
// ============================================================================

#[tokio::test]
async fn test_8_protobuf_rpc_stdio_server_full_dap_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("target_app"), b"bin").unwrap();

    let mut child = tokio::process::Command::new(dap_rpc_server_bin())
        .arg("--handshake")
        .arg("--connection-epoch=7")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--adapter-name=mock-dap")
        .arg("--adapter-bin")
        .arg(mock_dap_adapter_bin())
        .arg(match ADAPTER_MODE {
            DapExecutionMode::OsConfined => "--confined",
            DapExecutionMode::CleanEnvProcess => "--unconfined",
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-dap RPC binary");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-dap-rpc-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(7),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in dap test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake");

    assert_eq!(client.peer_info().module_id, MODULE_ID);
    let tools = client.list_tools().await.expect("list_tools");
    assert_eq!(tools.len(), 1);
    let descriptor_caps = tools[0].required_capabilities.clone();
    let sess = SessionId::initial();

    // 1. launch over Protobuf RPC
    let launch_out = client
        .invoke_tool(make_invocation(
            sess,
            1,
            serde_json::json!({
                "action": "launch",
                "session_id": "rpc-dap-1",
                "program": "target_app"
            }),
            descriptor_caps.clone(),
        ))
        .await
        .expect("RPC launch");
    assert!(!launch_out.is_error);
    assert_eq!(
        launch_out.details_json["snapshot"]["sessionId"],
        "rpc-dap-1"
    );

    // 2. set_breakpoint over Protobuf RPC
    let bp_out = client
        .invoke_tool(make_invocation(
            sess,
            2,
            serde_json::json!({
                "action": "set_breakpoint",
                "file": "src/main.rs",
                "line": 12
            }),
            descriptor_caps.clone(),
        ))
        .await
        .expect("RPC set_breakpoint");
    assert!(!bp_out.is_error);
    assert_eq!(bp_out.details_json["breakpoints"][0]["verified"], true);

    // 3. continue -> stops on breakpoint
    let cont_out = client
        .invoke_tool(make_invocation(
            sess,
            3,
            serde_json::json!({ "action": "continue" }),
            descriptor_caps.clone(),
        ))
        .await
        .expect("RPC continue");
    assert_eq!(cont_out.details_json["state"], "stopped");

    // 4. stack_trace & variables over Protobuf RPC
    let st_out = client
        .invoke_tool(make_invocation(
            sess,
            4,
            serde_json::json!({ "action": "stack_trace" }),
            descriptor_caps.clone(),
        ))
        .await
        .expect("RPC stack_trace");
    assert!(matches!(
        &st_out.content_blocks[0],
        ContentBlock::Text { text } if text.contains("compute_target")
    ));

    let var_out = client
        .invoke_tool(make_invocation(
            sess,
            5,
            serde_json::json!({
                "action": "variables",
                "variable_ref": 200
            }),
            descriptor_caps.clone(),
        ))
        .await
        .expect("RPC variables");
    assert!(matches!(
        &var_out.content_blocks[0],
        ContentBlock::Text { text } if text.contains("counter = 42")
    ));

    // 5. Outside-workspace launch over Protobuf RPC fails closed with CapabilityDenied!
    let escape_err = client
        .invoke_tool(make_invocation(
            sess,
            6,
            serde_json::json!({
                "action": "launch",
                "program": "/etc/passwd"
            }),
            descriptor_caps.clone(),
        ))
        .await
        .expect_err("outside-workspace program over RPC must fail closed");
    assert!(matches!(escape_err, SdkError::CapabilityDenied(_)));

    // 6. disconnect over Protobuf RPC
    let disc_out = client
        .invoke_tool(make_invocation(
            sess,
            7,
            serde_json::json!({ "action": "disconnect" }),
            descriptor_caps,
        ))
        .await
        .expect("RPC disconnect");
    assert!(!disc_out.is_error);

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-dap exits promptly")
        .expect("wait child");
    assert!(status.success());
}

// ============================================================================
// Paths, links and attach targets that are refused
// ============================================================================

#[cfg(unix)] // Making a link needs a privilege on Windows.
#[test]
fn dap_workspace_root_rejects_dangling_symlink_and_lazy_canonicalizes_root() {
    use std::os::unix::fs::symlink;

    use oms_tool_dap::DapWorkspaceRoot;

    let tmp = tempfile::tempdir().expect("tempdir");
    let ws_path = tmp.path().join("future_ws");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("create outside");

    // Construct DapWorkspaceRoot BEFORE `ws_path` exists on disk -> canonical_root is None
    let ws = DapWorkspaceRoot::new(&ws_path).expect("DapWorkspaceRoot::new before dir creation");
    std::fs::create_dir_all(&ws_path).expect("create future_ws");

    // 1. Existing outside symlink caught via lazy re-canonicalization
    let outside_bin = outside.join("evil_bin");
    std::fs::write(&outside_bin, "bin").expect("write outside_bin");
    symlink(&outside_bin, ws_path.join("escape_bin")).expect("symlink outside");
    assert!(
        matches!(
            ws.resolve_contained_path("escape_bin"),
            Err(DapError::OutsideWorkspace { .. })
        ),
        "symlink escape must be blocked after lazy root canonicalization"
    );

    // 2. Dangling symlink pointing outside workspace MUST fail closed!
    symlink(outside.join("missing_target"), ws_path.join("dangling_bin"))
        .expect("dangling symlink");
    assert!(
        matches!(
            ws.resolve_contained_path("dangling_bin"),
            Err(DapError::OutsideWorkspace { .. })
        ),
        "dangling symlink must fail closed in DapWorkspaceRoot::resolve_contained_path"
    );
}

#[tokio::test]
async fn attach_rejects_pid_zero_port_zero_and_unsafe_host_fail_closed() {
    use oms_tool_dap::{DapAttachRequest, DapClientConfig, DapExecutionMode, DapSessionManager};

    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");
    let caller = SessionId::new(900);

    // 1. pid == Some(0) rejected fail-closed before spawning adapter
    let err_pid0 = mgr
        .attach(
            caller,
            DapAttachRequest {
                dap_session_id: None,
                adapter_name: "mock".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: Vec::new(),
                pid: Some(0),
                host: None,
                port: None,
                cwd: None,
                principal: None,
                runtime: None,
            },
        )
        .await
        .expect_err("attach(pid=0) MUST fail closed");
    assert!(matches!(err_pid0, DapError::InvalidArgument(_)));

    // 2. port == Some(0) rejected fail-closed before spawning adapter
    let err_port0 = mgr
        .attach(
            caller,
            DapAttachRequest {
                dap_session_id: None,
                adapter_name: "mock".to_owned(),
                adapter_program: mock_dap_adapter_bin(),
                adapter_args: Vec::new(),
                pid: None,
                host: Some("127.0.0.1".to_owned()),
                port: Some(0),
                cwd: None,
                principal: None,
                runtime: None,
            },
        )
        .await
        .expect_err("attach(port=0) MUST fail closed");
    assert!(matches!(err_port0, DapError::InvalidArgument(_)));

    // 3. Empty, whitespace, leading-dash, and shell-metachar host strings rejected fail-closed
    for bad_host in [
        "",
        "   ",
        " 127.0.0.1",
        "127.0.0.1 --evil",
        "-oProxyCommand=id",
        "127.0.0.1;id",
        "host\nnewline",
    ] {
        let err_host = mgr
            .attach(
                caller,
                DapAttachRequest {
                    dap_session_id: None,
                    adapter_name: "mock".to_owned(),
                    adapter_program: mock_dap_adapter_bin(),
                    adapter_args: Vec::new(),
                    pid: None,
                    host: Some(bad_host.to_owned()),
                    port: Some(9229),
                    cwd: None,
                    principal: None,
                    runtime: None,
                },
            )
            .await
            .expect_err(&format!(
                "unsafe attach host `{bad_host:?}` MUST fail closed"
            ));
        assert!(
            matches!(err_host, DapError::InvalidArgument(_)),
            "expected InvalidArgument for host `{bad_host:?}`, got {err_host:?}"
        );
    }
}

fn launch_args(dap_session_id: &str) -> serde_json::Value {
    serde_json::json!({
        "action": "launch",
        "session_id": dap_session_id,
        "program": "app",
        "stop_on_entry": true
    })
}

#[cfg(unix)] // Windows refuses a sandboxed adapter, see the test below.
/// Launch with an adapter that writes a file and exits. Returns whether the file exists.
async fn adapter_can_write_file(mode: Option<DapExecutionMode>) -> bool {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let marker = tmp.path().join("written-by-adapter");
    let mut config = DapToolConfig::new(tmp.path()).with_adapter_command(
        "writer",
        "/bin/sh",
        ["-c".to_owned(), format!("echo x > '{}'", marker.display())],
    );
    if let Some(mode) = mode {
        config = config.with_execution_mode(mode);
    }
    let tool = DapTool::new(config);
    let grants = tool.descriptor().required_capabilities;
    tool.execute(
        make_invocation(SessionId::new(1), 1, launch_args("one"), grants),
        make_ctx(1),
    )
    .await
    .expect_err("the adapter exits without answering");
    marker.exists()
}

#[cfg(unix)]
#[tokio::test]
async fn adapters_are_confined_unless_the_caller_chooses_otherwise() {
    assert!(!adapter_can_write_file(None).await);
    assert!(adapter_can_write_file(Some(DapExecutionMode::CleanEnvProcess)).await);
}

#[cfg(windows)] // The sandbox of the other systems can read the workspace.
#[test]
fn a_sandboxed_adapter_is_refused_before_the_user_is_asked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "native",
        &[],
        DapExecutionMode::OsConfined,
    )));
    let error = tool
        .invocation_capabilities(&launch_args("one"))
        .expect_err("the call must be refused")
        .to_string();
    assert!(error.contains("confined = false"), "{error}");
}

fn adapter(name: &str, languages: &[&str], execution_mode: DapExecutionMode) -> DebugAdapter {
    DebugAdapter {
        name: name.to_owned(),
        program: mock_dap_adapter_bin(),
        args: Vec::new(),
        languages: languages
            .iter()
            .map(|&language| language.to_owned())
            .collect(),
        execution_mode,
        env: None,
    }
}

#[tokio::test]
async fn a_launch_asks_for_its_paths_and_for_what_its_adapter_can_do() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app.py"), b"print()").unwrap();
    std::fs::create_dir(tmp.path().join("data")).unwrap();
    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(adapter("native", &[], DapExecutionMode::OsConfined))
            .with_adapter(adapter(
                "debugpy",
                &["python"],
                DapExecutionMode::CleanEnvProcess,
            )),
    );
    let capabilities = |args: &serde_json::Value| tool.invocation_capabilities(args);
    let paths = |args: &serde_json::Value| -> Vec<String> {
        capabilities(args)
            .expect("capabilities")
            .into_iter()
            .filter_map(|capability| match capability {
                CapabilitySpec::FsRead { subpath, .. } => {
                    Some(subpath.expect("a named path").as_str().to_owned())
                }
                _ => None,
            })
            .collect()
    };
    let is_unconfined = |args: &serde_json::Value| {
        capabilities(args)
            .expect("capabilities")
            .iter()
            .any(|capability| {
                matches!(
                    capability,
                    CapabilitySpec::FsWrite { root_handle, .. }
                        if root_handle.as_str() == oms_contracts::HOST_FILESYSTEM_HANDLE
                )
            })
    };

    let script = serde_json::json!({
        "action": "launch",
        "program": format!("{}/app.py", tmp.path().display()),
        "cwd": "./data",
    });
    assert_eq!(paths(&script), ["app.py", "data"]);
    assert!(is_unconfined(&script));
    if cfg!(unix) {
        let binary = serde_json::json!({ "action": "launch", "program": "app" });
        assert!(!is_unconfined(&binary));
    }
    let breakpoint =
        serde_json::json!({ "action": "set_breakpoint", "file": "src/../app.py", "line": 1 });
    assert!(capabilities(&breakpoint).is_err(), "`..` is refused");

    let attach = serde_json::json!({
        "action": "attach", "adapter": "debugpy", "host": "127.0.0.1", "port": 5678
    });
    assert!(
        capabilities(&attach)
            .expect("capabilities")
            .iter()
            .any(|capability| matches!(
                capability,
                CapabilitySpec::NetworkConnect { origin, .. } if origin == "tcp://127.0.0.1:5678"
            ))
    );
    let unknown = serde_json::json!({ "action": "launch", "program": "app", "adapter": "gdb" });
    let error = capabilities(&unknown).expect_err("no such adapter");
    assert!(error.to_string().contains("native, debugpy"), "{error}");

    let session = SessionId::new(1);
    let granted = capabilities(&script).expect("capabilities");
    let result = tool
        .execute(make_invocation(session, 1, script, granted), make_ctx(1))
        .await
        .expect("launch");
    assert_eq!(result.details_json["snapshot"]["adapter"], "debugpy");
    tool.shutdown_all().await;
}

#[test]
fn calls_on_one_debug_session_share_a_lock_and_others_do_not() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = DapTool::new(DapToolConfig::new(tmp.path()));
    let footprint = |args: serde_json::Value| tool.invocation_footprint(&args).expect("footprint");
    let first = footprint(serde_json::json!({ "action": "continue", "session_id": "a" }));
    let same = footprint(serde_json::json!({ "action": "pause", "session_id": "a" }));
    let other = footprint(serde_json::json!({ "action": "pause", "session_id": "b" }));
    assert_eq!(first.exclusive_lock_keys, same.exclusive_lock_keys);
    assert_ne!(first.exclusive_lock_keys, other.exclusive_lock_keys);
    let unnamed = footprint(serde_json::json!({ "action": "continue" }));
    assert_eq!(unnamed.write_resources, first.read_resources);
}

#[tokio::test]
async fn an_adapter_that_ends_during_a_request_leaves_the_outcome_unknown() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    // It ends after it has read the start of the first request.
    let (program, args) = if cfg!(windows) {
        let program = std::env::var("ComSpec").expect("cmd.exe");
        (program, ["/d", "/c", "set /p line="].as_slice())
    } else {
        ("/bin/sh".to_owned(), ["-c", "read -r line"].as_slice())
    };
    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("ends", program, args.iter().copied())
            .with_execution_mode(DapExecutionMode::CleanEnvProcess),
    );
    let tool_grants = tool.descriptor().required_capabilities;
    let error = tool
        .execute(
            make_invocation(SessionId::new(1), 1, launch_args("one"), tool_grants),
            make_ctx(1),
        )
        .await
        .expect_err("the adapter is gone");
    assert!(matches!(&error, SdkError::ConnectionLost(_)), "{error:?}");

    let missing = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("missing", "/nonexistent/adapter", [""; 0])
            .with_execution_mode(DapExecutionMode::CleanEnvProcess),
    );
    let missing_grants = missing.descriptor().required_capabilities;
    let error = missing
        .execute(
            make_invocation(SessionId::new(1), 1, launch_args("one"), missing_grants),
            make_ctx(1),
        )
        .await
        .expect_err("there is no such adapter");
    assert!(matches!(&error, SdkError::Internal(_)), "{error:?}");
}

#[tokio::test]
async fn revoking_a_session_kills_its_adapters_in_both_modes() {
    for mode in [
        #[cfg(unix)] // Windows refuses a sandboxed adapter.
        DapExecutionMode::OsConfined,
        DapExecutionMode::CleanEnvProcess,
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("app"), b"bin").unwrap();
        let tool = DapTool::new(
            DapToolConfig::new(tmp.path())
                .with_adapter_command("mock", mock_dap_adapter_bin(), std::iter::empty::<String>())
                .with_execution_mode(mode),
        );
        let (revoked, other) = (SessionId::new(1), SessionId::new(2));
        let descriptor_caps = tool.descriptor().required_capabilities;
        let run = |session: SessionId, call_id: u64, args: serde_json::Value| {
            tool.execute(
                make_invocation(session, call_id, args, descriptor_caps.clone()),
                make_ctx(call_id),
            )
        };
        run(revoked, 1, launch_args("one")).await.expect("launch");
        run(revoked, 2, launch_args("two")).await.expect("launch");
        run(other, 3, launch_args("three")).await.expect("launch");

        let killed = tool.revoke_session(revoked).await.expect("revoke");
        assert_eq!(killed.len(), 2, "{mode:?}: both adapters must be killed");

        for args in [
            serde_json::json!({ "action": "threads" }),
            launch_args("four"),
        ] {
            let denied = run(revoked, 4, args)
                .await
                .expect_err("a revoked session must stay without an adapter");
            assert!(
                matches!(&denied, SdkError::CapabilityDenied(reason) if reason.contains("revoked")),
                "{mode:?}: got {denied:?}"
            );
        }
        run(other, 5, serde_json::json!({ "action": "threads" }))
            .await
            .expect("another session keeps its adapter");
        tool.shutdown_all().await;
    }
}

#[tokio::test]
async fn results_contain_no_terminal_control_sequences() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("mock", mock_dap_adapter_bin(), std::iter::empty::<String>())
            .with_execution_mode(ADAPTER_MODE),
    );
    let descriptor_caps = tool.descriptor().required_capabilities;
    let run = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation(SessionId::new(1), call_id, args, descriptor_caps.clone()),
            make_ctx(call_id),
        )
    };
    run(1, launch_args("one")).await.expect("launch");
    run(
        2,
        serde_json::json!({ "action": "evaluate", "expression": "emit_color_output" }),
    )
    .await
    .expect("evaluate");

    let value = run(
        3,
        serde_json::json!({ "action": "evaluate", "expression": "\u{1b}[31mred\u{1b}[0m" }),
    )
    .await
    .expect("evaluate");
    assert_eq!(
        value.details_json["evaluation"]["result"],
        "[repl] red => 42"
    );
    let output = run(4, serde_json::json!({ "action": "output" }))
        .await
        .expect("output");
    for (result, expected) in [(&value, "[repl] red => 42"), (&output, "passed\n")] {
        let ContentBlock::Text { text } = &result.content_blocks[0] else {
            panic!("expected text, got {:?}", result.content_blocks);
        };
        assert!(text.contains(expected), "got {text:?}");
        assert!(!text.contains('\u{1b}'), "got {text:?}");
        assert!(!result.details_json.to_string().contains("\\u001b"));
    }
    tool.shutdown_all().await;
}

#[tokio::test]
async fn running_code_in_an_adapter_without_a_sandbox_asks_for_full_access() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(adapter(
                "free",
                &["free"],
                DapExecutionMode::CleanEnvProcess,
            ))
            .with_adapter(adapter("boxed", &[], ADAPTER_MODE)),
    );
    let notice = |args: &serde_json::Value| {
        let capabilities = tool.invocation_capabilities(args).expect("capabilities");
        oms_contracts::wide_authority_notice(&capabilities)
    };
    let session = SessionId::new(1);
    let run = |args: serde_json::Value, granted: Vec<CapabilitySpec>| {
        tool.execute(make_invocation(session, 1, args, granted), make_ctx(1))
    };
    let start = |name: &str| {
        serde_json::json!({
            "action": "launch", "session_id": name, "adapter": name, "program": "app",
            "stop_on_entry": true
        })
    };
    let on = |session: &str, mut args: serde_json::Value| {
        args["session_id"] = session.into();
        args
    };
    let runs_code = [
        serde_json::json!({ "action": "evaluate", "expression": "1" }),
        serde_json::json!({ "action": "evaluate", "expression": "1", "context": "watch" }),
        serde_json::json!({ "action": "continue" }),
        serde_json::json!({ "action": "step_over" }),
        serde_json::json!({ "action": "step_in" }),
        serde_json::json!({ "action": "step_out" }),
        serde_json::json!({ "action": "set_breakpoint", "file": "app", "line": 1 }),
        serde_json::json!({ "action": "set_instruction_breakpoint" }),
        serde_json::json!({ "action": "write_memory" }),
        serde_json::json!({ "action": "custom_request" }),
    ];

    // The session is not known yet, so the call may reach the adapter without a sandbox.
    assert_eq!(
        notice(&on("free", runs_code[0].clone())),
        Some("NO SANDBOX")
    );
    let descriptor_caps = tool.descriptor().required_capabilities;
    run(start("free"), descriptor_caps.clone())
        .await
        .expect("launch");
    run(start("boxed"), descriptor_caps).await.expect("launch");

    for args in runs_code {
        assert_eq!(notice(&on("free", args.clone())), Some("NO SANDBOX"));
        assert_eq!(notice(&args), Some("NO SANDBOX"), "any session: {args}");
        if ADAPTER_MODE == DapExecutionMode::OsConfined {
            assert_eq!(notice(&on("boxed", args.clone())), None, "{args}");
        }
    }
    for action in ["threads", "output", "pause", "disconnect"] {
        assert_eq!(notice(&serde_json::json!({ "action": action })), None);
    }

    let evaluate = on(
        "free",
        serde_json::json!({ "action": "evaluate", "expression": "1", "context": "watch" }),
    );
    let read_only = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }];
    let refused = run(evaluate.clone(), read_only)
        .await
        .expect_err("approved without the notice");
    assert!(
        matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
        "{refused:?}"
    );
    let granted = tool
        .invocation_capabilities(&evaluate)
        .expect("capabilities");
    run(evaluate, granted).await.expect("approved evaluate");
    tool.shutdown_all().await;
}

#[tokio::test]
async fn ending_adapters_does_not_wait_for_answers_that_cannot_come() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("mock", mock_dap_adapter_bin(), ["--ignore-disconnect"])
            .with_execution_mode(DapExecutionMode::CleanEnvProcess),
    );
    let descriptor_caps = tool.descriptor().required_capabilities;
    let run = |session: SessionId, args: serde_json::Value| {
        tool.execute(
            make_invocation(session, 1, args, descriptor_caps.clone()),
            make_ctx(1),
        )
    };
    let session = SessionId::new(1);

    // Each adapter would cost 800 ms, one after the other.
    for name in ["one", "two", "three", "four"] {
        run(session, launch_args(name)).await.expect("launch");
    }
    let start = Instant::now();
    tool.shutdown_all().await;
    assert!(start.elapsed() < Duration::from_millis(2400));

    // An adapter that is gone or revoked cannot answer at all.
    run(session, launch_args("crashed")).await.expect("launch");
    run(
        session,
        serde_json::json!({ "action": "evaluate", "expression": "crash_adapter" }),
    )
    .await
    .expect_err("the adapter ends");
    run(session, launch_args("revoked")).await.expect("launch");
    let start = Instant::now();
    tool.revoke_session(session).await.expect("revoke");
    tool.shutdown_all().await;
    assert!(start.elapsed() < Duration::from_millis(800));
}

/// A tool whose mock adapter gets `flags`.
fn mock_tool(workspace: &Path, flags: &[&str]) -> DapTool {
    std::fs::write(workspace.join("app"), b"bin").expect("write app");
    DapTool::new(
        DapToolConfig::new(workspace)
            .with_adapter_command("mock", mock_dap_adapter_bin(), flags.iter().copied())
            .with_execution_mode(ADAPTER_MODE),
    )
}

async fn run(tool: &DapTool, args: serde_json::Value) -> Result<ToolOutput, SdkError> {
    let grants = tool.descriptor().required_capabilities;
    tool.execute(
        make_invocation(SessionId::new(1), 1, args, grants),
        make_ctx(1),
    )
    .await
}

fn text_of(output: &ToolOutput) -> &str {
    match output.content_blocks.as_slice() {
        [ContentBlock::Text { text }] => text,
        other => panic!("expected text, got {other:?}"),
    }
}

#[tokio::test]
async fn an_adapter_may_answer_the_launch_after_the_configuration() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &["--answer-launch-late"]);
    let launched = run(&tool, launch_args("late")).await.expect("launch");
    assert_eq!(launched.details_json["snapshot"]["status"], "stopped");
    tool.shutdown_all().await;
}

#[tokio::test]
async fn a_pause_that_does_not_come_is_not_reported() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for (flags, timeout_ms, expected) in [
        (["--ignore-pause"].as_slice(), 1, "did not pause"),
        (&[], 10_000, "Program paused."),
    ] {
        let tool = mock_tool(tmp.path(), flags);
        run(
            &tool,
            serde_json::json!({ "action": "launch", "program": "app" }),
        )
        .await
        .expect("launch");
        let paused = run(
            &tool,
            serde_json::json!({ "action": "pause", "timeout_ms": timeout_ms }),
        )
        .await
        .expect("pause");
        assert!(text_of(&paused).contains(expected), "{}", text_of(&paused));
        tool.shutdown_all().await;
    }
}

#[tokio::test]
async fn a_cancelled_wait_ends_and_keeps_the_session() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &["--ignore-pause"]);
    run(
        &tool,
        serde_json::json!({ "action": "launch", "program": "app" }),
    )
    .await
    .expect("launch");

    let (cancel, signal) = CancelSignal::channel();
    let mut ctx = make_ctx(2);
    ctx.cancel = signal;
    let args = serde_json::json!({ "action": "pause", "timeout_ms": 600_000 });
    let grants = tool.descriptor().required_capabilities;
    let pause = tool.execute(make_invocation(SessionId::new(1), 2, args, grants), ctx);
    let both = async {
        tokio::join!(pause, async {
            cancel.send(true).expect("the call listens");
        })
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .expect("the call must not wait for the program");
    assert!(matches!(&result, Err(SdkError::Cancelled(_))), "{result:?}");

    run(&tool, serde_json::json!({ "action": "threads" }))
        .await
        .expect("the session goes on");
    tool.shutdown_all().await;
}

/// Longer than any step here takes.
const DEADLINE: Duration = Duration::from_secs(20);

#[tokio::test]
async fn a_lost_connection_is_an_error_and_ends_the_adapter() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").unwrap();
    let session = SessionId::new(1);
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("manager");
    mgr.launch(
        session,
        DapLaunchRequest {
            dap_session_id: None,
            adapter_name: "mock".to_owned(),
            adapter_program: mock_dap_adapter_bin(),
            adapter_args: vec!["--break-connection".to_owned()],
            program: "app".to_owned(),
            program_args: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            accepts_directory_program: false,
            principal: None,
            runtime: None,
        },
    )
    .await
    .expect("launch");
    let pid = mgr
        .adapter_pid(session, None)
        .await
        .expect("session")
        .expect("pid");

    let lost = mgr.continue_exec(session, None, None, DEADLINE).await;
    assert!(
        matches!(&lost, Err(DapError::ConnectionLost(_))),
        "{lost:?}"
    );
    assert!(!process_is_running(pid), "the adapter must be gone");
}

#[tokio::test]
async fn an_adapter_that_does_not_read_its_input_is_killed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut config = DapClientConfig::for_workspace(tmp.path());
    config.request_timeout = Duration::from_millis(50);
    let client = DapClient::spawn_clean_env(
        "mock",
        tmp.path(),
        mock_dap_adapter_bin(),
        ["--read-nothing"],
        None,
        config,
    )
    .await
    .expect("spawn");
    let pid = client.pid().expect("pid");

    let more_than_a_pipe_holds = "x".repeat(1024 * 1024);
    let arguments = serde_json::json!({ "expression": more_than_a_pipe_holds });
    client
        .send_request("evaluate", Some(arguments), None)
        .await
        .expect_err("nobody reads it");
    let ended = client.wait_for_stop_or_terminate(0, DEADLINE).await;
    assert!(
        matches!(&ended, Err(DapError::ConnectionLost(_))),
        "{ended:?}"
    );
    assert!(!process_is_running(pid), "the adapter must be gone");
}

/// Start a call and drop it while it waits, as the RPC server does when the host cancels it.
async fn drop_halfway(tool: &DapTool, args: serde_json::Value) {
    tokio::select! {
        biased;
        ended = run(tool, args) => panic!("the adapter has not answered yet: {ended:?}"),
        () = std::future::ready(()) => {}
    }
}

/// Wait until the listed debug sessions are as expected.
async fn wait_for_sessions(tool: &DapTool, is_expected: impl Fn(&[serde_json::Value]) -> bool) {
    let expected = async {
        loop {
            let listed = run(tool, serde_json::json!({ "action": "sessions" }))
                .await
                .expect("sessions");
            let sessions = listed.details_json["sessions"].as_array().expect("a list");
            if is_expected(sessions) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(DEADLINE, expected)
        .await
        .expect("the action must go on");
}

#[tokio::test]
async fn actions_that_change_a_session_go_on_when_their_call_is_dropped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    drop_halfway(
        &tool,
        serde_json::json!({ "action": "attach", "pid": 1234 }),
    )
    .await;
    wait_for_sessions(&tool, |sessions| sessions.len() == 1).await;

    let breakpoint = serde_json::json!({ "action": "set_breakpoint", "file": "app", "line": 3 });
    drop_halfway(&tool, breakpoint).await;
    wait_for_sessions(&tool, |sessions| sessions[0]["breakpointCount"] == 1).await;

    drop_halfway(&tool, serde_json::json!({ "action": "disconnect" })).await;
    wait_for_sessions(&tool, <[_]>::is_empty).await;
}

#[tokio::test]
async fn a_cancelled_change_of_a_breakpoint_is_recorded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    run(&tool, launch_args("one")).await.expect("launch");
    for (args, count) in [
        (
            serde_json::json!({ "action": "set_breakpoint", "file": "app", "line": 3 }),
            1,
        ),
        (
            serde_json::json!({ "action": "remove_breakpoint", "file": "app", "line": 3 }),
            0,
        ),
    ] {
        let (cancel, signal) = CancelSignal::channel();
        let mut ctx = make_ctx(2);
        ctx.cancel = signal;
        let grants = tool.descriptor().required_capabilities;
        let call = tool.execute(make_invocation(SessionId::new(1), 2, args, grants), ctx);
        let (changed, ()) = tokio::join!(call, async {
            cancel.send(true).expect("the call listens");
        });
        let changed = changed.expect("the adapter has changed it");
        assert_eq!(changed.details_json["snapshot"]["breakpointCount"], count);
    }
    tool.shutdown_all().await;
}

#[tokio::test]
async fn a_refused_breakpoint_is_not_sent_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    run(&tool, launch_args("one")).await.expect("launch");
    let set = |line: u32, condition: &str| {
        run(
            &tool,
            serde_json::json!({
                "action": "set_breakpoint", "file": "app", "line": line, "condition": condition
            }),
        )
    };
    set(3, "x ===").await.expect_err("an invalid condition");
    let valid = set(5, "x == 1").await.expect("a valid breakpoint");
    assert_eq!(
        valid.details_json["breakpoints"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(valid.details_json["breakpoints"][0]["line"], 5);
    tool.shutdown_all().await;
}

#[tokio::test]
async fn scopes_without_a_frame_are_those_of_the_innermost_one() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    run(&tool, launch_args("one")).await.expect("launch");
    let scopes = run(&tool, serde_json::json!({ "action": "scopes" }))
        .await
        .expect("scopes");
    assert!(text_of(&scopes).contains("Locals"));
    tool.shutdown_all().await;
}

#[tokio::test]
async fn a_session_id_is_given_only_once() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = mock_tool(tmp.path(), &[]);
    let (first, second) = tokio::join!(
        run(&tool, launch_args("dap-session-1")),
        run(&tool, launch_args("dap-session-1")),
    );
    assert_ne!(first.is_ok(), second.is_ok(), "{first:?} {second:?}");

    let unnamed = run(
        &tool,
        serde_json::json!({ "action": "launch", "program": "app" }),
    )
    .await
    .expect("a new ID must be free");
    assert_ne!(
        unnamed.details_json["snapshot"]["sessionId"],
        "dap-session-1"
    );
    let listed = run(&tool, serde_json::json!({ "action": "sessions" }))
        .await
        .expect("sessions");
    assert_eq!(
        listed.details_json["sessions"].as_array().map(Vec::len),
        Some(2)
    );
    tool.shutdown_all().await;
}

#[test]
fn descriptor_advertises_full_access_when_an_adapter_is_unconfined() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let confined = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "boxed",
        &[],
        DapExecutionMode::OsConfined,
    )));
    let confined_caps = confined.descriptor().required_capabilities;
    assert_eq!(oms_contracts::wide_authority_notice(&confined_caps), None);
    assert!(confined_caps.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::ProcessSpawn {
            allow_network: false,
            ..
        }
    )));
    assert!(!confined_caps.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::FsWrite { root_handle, .. }
            if root_handle.as_str() == oms_contracts::HOST_FILESYSTEM_HANDLE
    )));

    let unconfined_mode = DapTool::new(
        DapToolConfig::new(tmp.path()).with_execution_mode(DapExecutionMode::CleanEnvProcess),
    );
    let mixed_adapters = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined))
            .with_adapter(adapter(
                "free",
                &["python"],
                DapExecutionMode::CleanEnvProcess,
            )),
    );

    for tool in [unconfined_mode, mixed_adapters] {
        let caps = tool.descriptor().required_capabilities;
        assert_eq!(
            oms_contracts::wide_authority_notice(&caps),
            Some("NO SANDBOX"),
            "descriptor must trigger NO SANDBOX notice: {caps:?}"
        );
        assert!(
            caps.iter().any(|capability| matches!(
                capability,
                CapabilitySpec::ProcessSpawn {
                    allow_network: true,
                    ..
                }
            )),
            "descriptor must advertise network-enabled ProcessSpawn: {caps:?}"
        );
        assert!(
            !caps.iter().any(|capability| matches!(
                capability,
                CapabilitySpec::ProcessSpawn {
                    allow_network: false,
                    ..
                }
            )),
            "descriptor must replace allow_network=false ProcessSpawn: {caps:?}"
        );
        assert!(
            caps.iter().any(|capability| matches!(
                capability,
                CapabilitySpec::FsWrite { root_handle, .. }
                    if root_handle.as_str() == oms_contracts::HOST_FILESYSTEM_HANDLE
            )),
            "descriptor must advertise HOST_FILESYSTEM_HANDLE write: {caps:?}"
        );
    }
}

#[tokio::test]
async fn unconfined_launch_attach_and_eval_require_both_host_fs_and_network_spawn_grants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let mut config = DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "free",
        &["free"],
        DapExecutionMode::CleanEnvProcess,
    ));
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        config = config.with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined));
    }
    let tool = DapTool::new(config);
    let session = SessionId::new(41);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let host_fs_write = CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new(oms_contracts::HOST_FILESYSTEM_HANDLE).unwrap(),
        subpath: None,
        max_write_bytes: None,
    };
    let spawn = |allow_network| CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![
            ResourceHandleId::new(oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE).unwrap(),
            ResourceHandleId::new(oms_tool_dap::DEBUG_CONTROL_HANDLE).unwrap(),
        ],
        allow_network,
    };

    let sandbox_only = vec![spawn(false), ws_read.clone()];
    let host_fs_without_network = vec![spawn(false), host_fs_write.clone(), ws_read.clone()];
    let network_without_host_fs = vec![spawn(true), ws_read.clone()];
    let host_fs_without_spawn = vec![host_fs_write.clone(), ws_read.clone()];

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-launch",
        "adapter": "free",
        "program": "app"
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-attach",
        "adapter": "free",
        "pid": 1234
    });

    for (label, args) in [("launch", &launch_free), ("attach", &attach_free)] {
        for (grant_name, grants) in [
            ("sandbox_only", &sandbox_only),
            ("host_fs_without_network", &host_fs_without_network),
            ("network_without_host_fs", &network_without_host_fs),
        ] {
            let refused = tool
                .execute(
                    make_invocation(session, 1, args.clone(), grants.clone()),
                    make_ctx(1),
                )
                .await
                .expect_err(&format!(
                    "unconfined {label} must reject insufficient grant `{grant_name}`"
                ));
            assert!(
                matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
                "expected not-sandboxed denial for {label} with {grant_name}, got {refused:?}"
            );
        }
    }

    // No session may have been started by any denied launch/attach.
    let listed = tool
        .execute(
            make_invocation(
                session,
                2,
                serde_json::json!({ "action": "sessions" }),
                vec![ws_read.clone()],
            ),
            make_ctx(2),
        )
        .await
        .expect("sessions");
    assert_eq!(
        listed.details_json["sessions"].as_array().map(Vec::len),
        Some(0)
    );

    // Confined launch still succeeds with sandbox-only grants on Unix.
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        let launch_boxed = serde_json::json!({
            "action": "launch",
            "session_id": "boxed-launch",
            "adapter": "boxed",
            "program": "app",
            "stop_on_entry": true
        });
        tool.execute(
            make_invocation(session, 3, launch_boxed, sandbox_only.clone()),
            make_ctx(3),
        )
        .await
        .expect("confined launch succeeds with sandbox-only grants");
    }

    // Full-access grants admit unconfined launch and attach.
    let launch_grants = tool
        .invocation_capabilities(&launch_free)
        .expect("launch capabilities");
    tool.execute(
        make_invocation(session, 4, launch_free, launch_grants),
        make_ctx(4),
    )
    .await
    .expect("unconfined launch succeeds with full-access grants");

    let attach_grants = tool
        .invocation_capabilities(&attach_free)
        .expect("attach capabilities");
    tool.execute(
        make_invocation(session, 5, attach_free, attach_grants),
        make_ctx(5),
    )
    .await
    .expect("unconfined attach succeeds with full-access grants");

    // Running code on the unconfined session also requires BOTH host FS write AND network spawn.
    let eval_watch = serde_json::json!({
        "action": "evaluate",
        "session_id": "free-launch",
        "expression": "1",
        "context": "watch"
    });
    for (grant_name, grants) in [
        ("sandbox_only", &sandbox_only),
        ("host_fs_without_network", &host_fs_without_network),
        ("network_without_host_fs", &network_without_host_fs),
        ("host_fs_without_spawn", &host_fs_without_spawn),
    ] {
        let refused = tool
            .execute(
                make_invocation(session, 6, eval_watch.clone(), grants.clone()),
                make_ctx(6),
            )
            .await
            .expect_err(&format!(
                "unconfined evaluate(watch) must reject insufficient grant `{grant_name}`"
            ));
        assert!(
            matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
            "expected not-sandboxed denial for evaluate(watch) with {grant_name}, got {refused:?}"
        );
    }

    let eval_grants = tool
        .invocation_capabilities(&eval_watch)
        .expect("evaluate capabilities");
    tool.execute(
        make_invocation(session, 7, eval_watch, eval_grants),
        make_ctx(7),
    )
    .await
    .expect("unconfined evaluate(watch) succeeds with full-access grants");

    tool.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_rpc_server_advertises_no_sandbox_and_enforces_full_access_grants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("target_app"), b"bin").expect("write target_app");

    let mut child = tokio::process::Command::new(dap_rpc_server_bin())
        .arg("--handshake")
        .arg("--connection-epoch=8")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--adapter-name=mock-dap")
        .arg("--adapter-bin")
        .arg(mock_dap_adapter_bin())
        .arg("--unconfined")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-dap --unconfined");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-dap-rpc-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(8),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in dap test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake");

    let tools = client.list_tools().await.expect("list_tools");
    assert_eq!(tools.len(), 1);
    let descriptor_caps = tools[0].required_capabilities.clone();
    assert_eq!(
        oms_contracts::wide_authority_notice(&descriptor_caps),
        Some("NO SANDBOX"),
        "RPC tool descriptor under --unconfined must trigger NO SANDBOX: {descriptor_caps:?}"
    );

    let session = SessionId::initial();
    let sandbox_only = vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE).unwrap(),
                ResourceHandleId::new(oms_tool_dap::DEBUG_CONTROL_HANDLE).unwrap(),
            ],
            allow_network: false,
        },
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        },
    ];
    let launch_args_json = serde_json::json!({
        "action": "launch",
        "session_id": "rpc-unconfined",
        "program": "target_app"
    });
    let empty_refused = client
        .invoke_tool(make_invocation(
            session,
            1,
            launch_args_json.clone(),
            Vec::new(),
        ))
        .await
        .expect_err("unconfined RPC launch must reject empty invocation grants");
    assert!(
        matches!(&empty_refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
        "expected not-sandboxed denial for empty grants, got {empty_refused:?}"
    );

    let refused = client
        .invoke_tool(make_invocation(
            session,
            2,
            launch_args_json.clone(),
            sandbox_only,
        ))
        .await
        .expect_err("unconfined RPC launch must reject sandbox-only grants");
    assert!(
        matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
        "expected not-sandboxed denial, got {refused:?}"
    );

    let launched = client
        .invoke_tool(make_invocation(
            session,
            3,
            launch_args_json,
            descriptor_caps.clone(),
        ))
        .await
        .expect("unconfined RPC launch succeeds with descriptor capabilities");
    assert!(!launched.is_error);

    let _ = client
        .invoke_tool(make_invocation(
            session,
            4,
            serde_json::json!({ "action": "disconnect" }),
            descriptor_caps,
        ))
        .await;
    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-dap exits promptly")
        .expect("wait child");
    assert!(status.success());
}

#[tokio::test]
async fn unconfined_actions_reject_subpath_restricted_and_byte_capped_host_fs_grants() {
    use oms_contracts::RelativeResourcePath;

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let tool = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "free",
        &["free"],
        DapExecutionMode::CleanEnvProcess,
    )));
    let session = SessionId::new(42);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let full_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![
            ResourceHandleId::new(oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE).unwrap(),
            ResourceHandleId::new(oms_tool_dap::DEBUG_CONTROL_HANDLE).unwrap(),
        ],
        allow_network: true,
    };
    let host_write = |subpath: Option<RelativeResourcePath>, max_write_bytes: Option<u64>| {
        CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new(oms_contracts::HOST_FILESYSTEM_HANDLE).unwrap(),
            subpath,
            max_write_bytes,
        }
    };

    let subpath_tmp = RelativeResourcePath::parse("tmp").expect("relative subpath");
    let invalid_grant_sets = [
        (
            "byte_capped_host_fs",
            vec![
                full_spawn.clone(),
                host_write(None, Some(1024)),
                ws_read.clone(),
            ],
        ),
        (
            "subpath_restricted_host_fs",
            vec![
                full_spawn.clone(),
                host_write(Some(subpath_tmp.clone()), None),
                ws_read.clone(),
            ],
        ),
        (
            "root_subpath_with_byte_cap",
            vec![
                full_spawn.clone(),
                host_write(Some(RelativeResourcePath::root()), Some(u64::MAX)),
                ws_read.clone(),
            ],
        ),
        (
            "split_subpath_and_byte_cap_writes",
            vec![
                full_spawn.clone(),
                host_write(Some(subpath_tmp), None),
                host_write(None, Some(4096)),
                ws_read.clone(),
            ],
        ),
    ];

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-fs-check",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-fs-attach",
        "adapter": "free",
        "pid": 1234
    });

    for (label, args) in [("launch", &launch_free), ("attach", &attach_free)] {
        for (grant_name, grants) in &invalid_grant_sets {
            let refused = tool
                .execute(
                    make_invocation(session, 1, args.clone(), grants.clone()),
                    make_ctx(1),
                )
                .await
                .expect_err(&format!(
                    "unconfined {label} must reject `{grant_name}` grant"
                ));
            assert!(
                matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
                "expected not-sandboxed denial for {label} with {grant_name}, got {refused:?}"
            );
        }
    }

    // Root subpath (`""`) with `max_write_bytes: None` is equivalent to `subpath: None` and admitted.
    let root_unbounded_grants = vec![
        full_spawn.clone(),
        host_write(Some(RelativeResourcePath::root()), None),
        ws_read.clone(),
    ];
    tool.execute(
        make_invocation(session, 2, launch_free, root_unbounded_grants.clone()),
        make_ctx(2),
    )
    .await
    .expect("unconfined launch succeeds with root host-filesystem write and no byte cap");

    // Running code (`evaluate(watch)`) on the unconfined session also rejects restricted FsWrite grants.
    let eval_watch = serde_json::json!({
        "action": "evaluate",
        "session_id": "free-fs-check",
        "expression": "counter + 1",
        "context": "watch"
    });
    for (grant_name, grants) in &invalid_grant_sets {
        let refused = tool
            .execute(
                make_invocation(session, 3, eval_watch.clone(), grants.clone()),
                make_ctx(3),
            )
            .await
            .expect_err(&format!(
                "unconfined evaluate(watch) must reject `{grant_name}` grant"
            ));
        assert!(
            matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
            "expected not-sandboxed denial for evaluate(watch) with {grant_name}, got {refused:?}"
        );
    }

    tool.execute(
        make_invocation(session, 4, eval_watch, root_unbounded_grants),
        make_ctx(4),
    )
    .await
    .expect("unconfined evaluate(watch) succeeds with root unbounded host-filesystem write");

    tool.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_actions_require_debug_program_handle_on_network_enabled_process_spawn() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let tool = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "free",
        &["free"],
        DapExecutionMode::CleanEnvProcess,
    )));
    let session = SessionId::new(43);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let host_fs_write = CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new(oms_contracts::HOST_FILESYSTEM_HANDLE).unwrap(),
        subpath: None,
        max_write_bytes: None,
    };
    let spawn = |handles: &[&str], allow_network: bool| CapabilitySpec::ProcessSpawn {
        allowed_program_handles: handles
            .iter()
            .map(|handle| ResourceHandleId::new(*handle).unwrap())
            .collect(),
        allow_network,
    };

    let split_dap_and_unrelated = vec![
        spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], false),
        spawn(&["unrelated-program"], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    let split_dap_and_debug_control = vec![
        spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], false),
        spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    let split_dap_and_empty = vec![
        spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], false),
        spawn(&[], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    let split_control_and_empty = vec![
        spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], false),
        spawn(&[], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    let empty_handles_network_spawn =
        vec![spawn(&[], true), host_fs_write.clone(), ws_read.clone()];
    let unrelated_network_spawn = vec![
        spawn(&["unrelated-program"], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-handles",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-handles-attach",
        "adapter": "free",
        "pid": 1234
    });

    // Split grants must NOT satisfy unconfined launch or attach (including splitting
    // `dap-adapter` without network and `debug-control` with network).
    for (label, args) in [("launch", &launch_free), ("attach", &attach_free)] {
        for (grant_name, grants) in [
            ("split_dap_and_unrelated", &split_dap_and_unrelated),
            ("split_dap_and_debug_control", &split_dap_and_debug_control),
            ("split_dap_and_empty", &split_dap_and_empty),
        ] {
            let refused = tool
                .execute(
                    make_invocation(session, 1, args.clone(), grants.clone()),
                    make_ctx(1),
                )
                .await
                .expect_err(&format!(
                    "unconfined {label} must reject split ProcessSpawn grant `{grant_name}`"
                ));
            assert!(
                matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
                "expected not-sandboxed denial for {label} with {grant_name}, got {refused:?}"
            );
        }
    }

    // Launch with valid single-spec network spawn authorizing `dap-adapter`.
    let dap_handle_grants = vec![
        spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    let debug_control_grants = vec![
        spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    tool.execute(
        make_invocation(session, 2, launch_free, dap_handle_grants.clone()),
        make_ctx(2),
    )
    .await
    .expect("unconfined launch succeeds with single-spec dap-adapter network spawn");

    // Non-exec evaluate contexts (`watch`, `hover`, `variables`, `clipboard`) on an unconfined
    // session must reject empty, unrelated, and split ProcessSpawn grants.
    for context in ["watch", "hover", "variables", "clipboard"] {
        let eval_args = serde_json::json!({
            "action": "evaluate",
            "session_id": "free-handles",
            "expression": "counter + 1",
            "context": context
        });
        for (grant_name, grants) in [
            ("empty_handles_network_spawn", &empty_handles_network_spawn),
            ("unrelated_network_spawn", &unrelated_network_spawn),
            ("split_dap_and_unrelated", &split_dap_and_unrelated),
            ("split_control_and_empty", &split_control_and_empty),
        ] {
            let refused = tool
                .execute(
                    make_invocation(session, 3, eval_args.clone(), grants.clone()),
                    make_ctx(3),
                )
                .await
                .expect_err(&format!(
                    "unconfined evaluate({context}) must reject `{grant_name}`"
                ));
            assert!(
                matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
                "expected not-sandboxed denial for evaluate({context}) with {grant_name}, got {refused:?}"
            );
        }

        // Single-spec grant authorizing `debug-control` with `allow_network: true` succeeds.
        tool.execute(
            make_invocation(session, 4, eval_args, debug_control_grants.clone()),
            make_ctx(4),
        )
        .await
        .expect("unconfined evaluate succeeds with debug-control network spawn");
    }

    tool.shutdown_all().await;
}

#[tokio::test]
async fn authority_layers_enforce_fs_write_and_network_connect_for_unconfined_adapters() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let scope = ResourceScope::Single(51);
    let session = SessionId::new(44);

    let make_layers =
        |fs_read: bool, process_spawn: bool, fs_write: bool, network_connect: bool| {
            let mut flags = CapFlags::empty();
            flags.fs_read = fs_read;
            flags.process_spawn = process_spawn;
            flags.fs_write = fs_write;
            flags.network_connect = network_connect;
            let cap_set = CapabilitySet {
                flags,
                resource_scope: scope,
                secret_scope: ResourceScope::Empty,
            };
            AuthorityLayers {
                admin: CapabilitySet::unbounded(),
                user: CapabilitySet::unbounded(),
                module: CapabilitySet::unbounded(),
                session: cap_set,
                parent: CapabilitySet::unbounded(),
                invocation: cap_set,
            }
        };

    let full_grants = vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE).unwrap(),
                ResourceHandleId::new(oms_tool_dap::DEBUG_CONTROL_HANDLE).unwrap(),
            ],
            allow_network: true,
        },
        CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new(oms_contracts::HOST_FILESYSTEM_HANDLE).unwrap(),
            subpath: None,
            max_write_bytes: None,
        },
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        },
    ];

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-kernel",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-kernel-attach",
        "adapter": "free",
        "pid": 1234
    });

    // Pre-launch an unconfined session in a shared manager to exercise `can_run_code()` actions.
    let mgr = Arc::new(
        DapSessionManager::new(
            tmp.path(),
            DapClientConfig::for_workspace(tmp.path()),
            DapExecutionMode::CleanEnvProcess,
        )
        .expect("manager"),
    );
    mgr.launch(
        session,
        DapLaunchRequest {
            dap_session_id: Some("pre-unconfined".to_owned()),
            adapter_name: "free".to_owned(),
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
    )
    .await
    .expect("pre-launch unconfined session");

    let no_write_layers = make_layers(true, true, false, true);
    let no_network_layers = make_layers(true, true, true, false);
    let readonly_layers = make_layers(true, false, false, false);
    let full_layers = make_layers(true, true, true, true);

    // 1. Layers forbidding fs_write or network_connect deny unconfined launch, attach, and
    //    `can_run_code()` actions with both full-access and empty invocation grants.
    for (layer_name, layers) in [
        ("no_fs_write", no_write_layers),
        ("no_network_connect", no_network_layers),
    ] {
        let mut cfg = DapToolConfig::new(tmp.path())
            .with_adapter(adapter(
                "free",
                &["free"],
                DapExecutionMode::CleanEnvProcess,
            ))
            .with_authority_layers(layers, scope);
        if ADAPTER_MODE == DapExecutionMode::OsConfined {
            cfg = cfg.with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined));
        }
        let tool = DapTool::with_session_manager(cfg, Arc::clone(&mgr));

        for grants in [full_grants.clone(), Vec::new()] {
            for args in [
                launch_free.clone(),
                attach_free.clone(),
                serde_json::json!({
                    "action": "evaluate",
                    "session_id": "pre-unconfined",
                    "expression": "counter + 1",
                    "context": "watch"
                }),
                serde_json::json!({
                    "action": "evaluate",
                    "session_id": "pre-unconfined",
                    "expression": "counter + 1",
                    "context": "repl"
                }),
                serde_json::json!({
                    "action": "continue",
                    "session_id": "pre-unconfined"
                }),
                serde_json::json!({
                    "action": "set_breakpoint",
                    "session_id": "pre-unconfined",
                    "file": "app",
                    "line": 1
                }),
            ] {
                let err = tool
                    .execute(
                        make_invocation(session, 1, args.clone(), grants.clone()),
                        make_ctx(1),
                    )
                    .await
                    .expect_err(&format!("{layer_name} must deny unconfined action {args}"));
                assert!(
                    matches!(err, SdkError::CapabilityDenied(_)),
                    "expected CapabilityDenied for {layer_name} on {args}, got {err:?}"
                );
            }
        }

        // Read-only non-code-running inspection on the unconfined session still succeeds.
        tool.execute(
            make_invocation(
                session,
                2,
                serde_json::json!({ "action": "threads", "session_id": "pre-unconfined" }),
                Vec::new(),
            ),
            make_ctx(2),
        )
        .await
        .expect("threads inspection remains allowed");

        // Confined launch and execution actions still succeed without fs_write / network_connect.
        if ADAPTER_MODE == DapExecutionMode::OsConfined {
            let boxed_sid = format!("boxed-{layer_name}");
            tool.execute(
                make_invocation(
                    session,
                    20,
                    serde_json::json!({
                        "action": "launch",
                        "session_id": boxed_sid,
                        "adapter": "boxed",
                        "program": "app",
                        "stop_on_entry": true
                    }),
                    Vec::new(),
                ),
                make_ctx(20),
            )
            .await
            .expect("confined launch succeeds without fs_write or network_connect");
            tool.execute(
                make_invocation(
                    session,
                    21,
                    serde_json::json!({
                        "action": "evaluate",
                        "session_id": boxed_sid,
                        "expression": "counter + 1",
                        "context": "watch"
                    }),
                    Vec::new(),
                ),
                make_ctx(21),
            )
            .await
            .expect("confined evaluate(watch) succeeds without fs_write or network_connect");
        }
    }

    // 2. Read-only authority_layers with EMPTY granted_capabilities must deny `evaluate(watch)`
    //    (and hover/variables/clipboard) on an unconfined session while allowing `threads`.
    let readonly_tool = DapTool::with_session_manager(
        DapToolConfig::new(tmp.path())
            .with_adapter(adapter(
                "free",
                &["free"],
                DapExecutionMode::CleanEnvProcess,
            ))
            .with_authority_layers(readonly_layers, scope),
        Arc::clone(&mgr),
    );
    for context in ["watch", "hover", "variables", "clipboard"] {
        let err = readonly_tool
            .execute(
                make_invocation(
                    session,
                    3,
                    serde_json::json!({
                        "action": "evaluate",
                        "session_id": "pre-unconfined",
                        "expression": "counter + 1",
                        "context": context
                    }),
                    Vec::new(),
                ),
                make_ctx(3),
            )
            .await
            .expect_err(&format!(
                "readonly authority_layers must deny unconfined evaluate({context}) with empty grants"
            ));
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
    }
    readonly_tool
        .execute(
            make_invocation(
                session,
                4,
                serde_json::json!({ "action": "threads", "session_id": "pre-unconfined" }),
                Vec::new(),
            ),
            make_ctx(4),
        )
        .await
        .expect("readonly authority_layers still admits non-code-running threads");

    // 3. Full authority_layers (fs_read + process_spawn + fs_write + network_connect) admits
    //    unconfined launch, attach, and evaluate(watch).
    let full_tool = DapTool::with_session_manager(
        DapToolConfig::new(tmp.path())
            .with_adapter(adapter(
                "free",
                &["free"],
                DapExecutionMode::CleanEnvProcess,
            ))
            .with_authority_layers(full_layers, scope),
        Arc::clone(&mgr),
    );
    full_tool
        .execute(
            make_invocation(session, 5, launch_free, full_grants.clone()),
            make_ctx(5),
        )
        .await
        .expect("full authority_layers admits unconfined launch");
    full_tool
        .execute(
            make_invocation(
                session,
                6,
                serde_json::json!({
                    "action": "evaluate",
                    "session_id": "free-kernel",
                    "expression": "counter + 1",
                    "context": "watch"
                }),
                full_grants,
            ),
            make_ctx(6),
        )
        .await
        .expect("full authority_layers admits unconfined evaluate(watch)");

    mgr.shutdown_all().await;
}

#[tokio::test]
async fn parent_capabilities_enforce_unconfined_attenuation_even_after_confined_launch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let scope = ResourceScope::Single(52);
    let session = SessionId::new(45);

    let make_parent_caps = |fs_write: bool, network_connect: bool| {
        let mut flags = CapFlags::empty();
        flags.fs_read = true;
        flags.process_spawn = true;
        flags.fs_write = fs_write;
        flags.network_connect = network_connect;
        flags.delegate = true;
        CapabilitySet {
            flags,
            resource_scope: scope,
            secret_scope: ResourceScope::Empty,
        }
    };

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-parent",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-parent-attach",
        "adapter": "free",
        "pid": 1234
    });

    // 1. Explicit parent_capabilities missing fs_write or network_connect deny unconfined launch
    //    and attach, even after a confined launch succeeded for the same OMS session.
    for (label, parent_caps) in [
        ("neither_write_nor_network", make_parent_caps(false, false)),
        ("missing_fs_write", make_parent_caps(false, true)),
        ("missing_network_connect", make_parent_caps(true, false)),
    ] {
        let mut cfg = DapToolConfig::new(tmp.path())
            .with_adapter(adapter(
                "free",
                &["free"],
                DapExecutionMode::CleanEnvProcess,
            ))
            .with_parent_capabilities(parent_caps, scope);
        if ADAPTER_MODE == DapExecutionMode::OsConfined {
            cfg = cfg.with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined));
        }
        let tool = DapTool::new(cfg);

        if ADAPTER_MODE == DapExecutionMode::OsConfined {
            tool.execute(
                make_invocation(
                    session,
                    1,
                    serde_json::json!({
                        "action": "launch",
                        "session_id": "boxed-first",
                        "adapter": "boxed",
                        "program": "app",
                        "stop_on_entry": true
                    }),
                    Vec::new(),
                ),
                make_ctx(1),
            )
            .await
            .expect("confined launch succeeds first");
        }

        let descriptor_caps = tool.descriptor().required_capabilities;
        for (action_name, args) in [("launch", &launch_free), ("attach", &attach_free)] {
            let err = tool
                .execute(
                    make_invocation(session, 2, args.clone(), descriptor_caps.clone()),
                    make_ctx(2),
                )
                .await
                .expect_err(&format!(
                    "{label} parent_capabilities must deny unconfined {action_name}"
                ));
            assert!(
                matches!(
                    &err,
                    SdkError::CapabilityDenied(reason)
                        if reason.contains("exceed parent session authority")
                ),
                "expected authority amplification denial for {label} on {action_name}, got {err:?}"
            );
        }

        tool.shutdown_all().await;
    }

    // 2. Full parent_capabilities admit both unconfined and confined adapters in the same OMS
    //    session, and `revoke_session` kills all of them.
    let mut full_cfg = DapToolConfig::new(tmp.path())
        .with_adapter(adapter(
            "free",
            &["free"],
            DapExecutionMode::CleanEnvProcess,
        ))
        .with_parent_capabilities(make_parent_caps(true, true), scope);
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        full_cfg = full_cfg.with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined));
    }
    let full_tool = DapTool::new(full_cfg);
    let full_descriptor_caps = full_tool.descriptor().required_capabilities;

    full_tool
        .execute(
            make_invocation(session, 3, launch_free, full_descriptor_caps.clone()),
            make_ctx(3),
        )
        .await
        .expect("full parent_capabilities admits unconfined launch");

    let mut expected_killed = 1;
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        full_tool
            .execute(
                make_invocation(
                    session,
                    4,
                    serde_json::json!({
                        "action": "launch",
                        "session_id": "boxed-second",
                        "adapter": "boxed",
                        "program": "app",
                        "stop_on_entry": true
                    }),
                    full_descriptor_caps,
                ),
                make_ctx(4),
            )
            .await
            .expect("confined launch in same session succeeds");
        expected_killed = 2;
    }

    let killed = full_tool.revoke_session(session).await.expect("revoke");
    assert_eq!(
        killed.len(),
        expected_killed,
        "revoking the session must kill both unconfined and confined adapters"
    );
    full_tool.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_actions_fail_closed_on_empty_invocation_grants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let session = SessionId::new(46);

    // 1. Default config (no authority_layers, no parent_capabilities, require_invocation_grants=false)
    //    with an unconfined adapter via `with_adapter_command` + `with_execution_mode(CleanEnvProcess)`.
    let default_cmd_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter_command("mock", mock_dap_adapter_bin(), std::iter::empty::<String>())
            .with_execution_mode(DapExecutionMode::CleanEnvProcess),
    );
    for (label, args) in [
        (
            "launch",
            serde_json::json!({
                "action": "launch",
                "session_id": "empty-cmd-launch",
                "program": "app",
                "stop_on_entry": true
            }),
        ),
        (
            "attach",
            serde_json::json!({
                "action": "attach",
                "session_id": "empty-cmd-attach",
                "pid": 1234
            }),
        ),
    ] {
        let refused = default_cmd_tool
            .execute(make_invocation(session, 1, args, Vec::new()), make_ctx(1))
            .await
            .expect_err(&format!(
                "unconfined {label} must fail closed on empty invocation grants"
            ));
        assert!(
            matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
            "expected not-sandboxed denial for empty-grant {label}, got {refused:?}"
        );
    }
    let listed_cmd = default_cmd_tool
        .execute(
            make_invocation(
                session,
                2,
                serde_json::json!({ "action": "sessions" }),
                Vec::new(),
            ),
            make_ctx(2),
        )
        .await
        .expect("sessions");
    assert_eq!(
        listed_cmd.details_json["sessions"].as_array().map(Vec::len),
        Some(0),
        "empty-grant launch/attach must not start any session"
    );

    // 2. Named unconfined adapter via `with_adapter`: empty grants fail closed on launch, attach,
    //    and every code-running action against a live unconfined session.
    let tool = DapTool::new(DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "free",
        &["free"],
        DapExecutionMode::CleanEnvProcess,
    )));
    let descriptor_caps = tool.descriptor().required_capabilities;
    assert_eq!(
        oms_contracts::wide_authority_notice(&descriptor_caps),
        Some("NO SANDBOX")
    );

    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "empty-named-launch",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "empty-named-attach",
        "adapter": "free",
        "pid": 1234
    });

    for (label, args) in [("launch", &launch_free), ("attach", &attach_free)] {
        let refused = tool
            .execute(
                make_invocation(session, 3, args.clone(), Vec::new()),
                make_ctx(3),
            )
            .await
            .expect_err(&format!(
                "named unconfined {label} must fail closed on empty grants"
            ));
        assert!(
            matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
            "expected not-sandboxed denial for {label}, got {refused:?}"
        );
    }

    // Explicit descriptor capabilities admit launch.
    tool.execute(
        make_invocation(session, 4, launch_free, descriptor_caps.clone()),
        make_ctx(4),
    )
    .await
    .expect("unconfined launch succeeds with explicit descriptor capabilities");

    // Every code-running action on the unconfined session must fail closed on empty grants.
    let code_running_actions = [
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1", "context": "watch" }),
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1", "context": "hover" }),
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1", "context": "variables" }),
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1", "context": "clipboard" }),
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1", "context": "repl" }),
        serde_json::json!({ "action": "evaluate", "session_id": "empty-named-launch", "expression": "counter + 1" }),
        serde_json::json!({ "action": "set_breakpoint", "session_id": "empty-named-launch", "file": "app", "line": 1 }),
        serde_json::json!({ "action": "set_instruction_breakpoint", "session_id": "empty-named-launch", "instruction_reference": "0x401000" }),
        serde_json::json!({ "action": "continue", "session_id": "empty-named-launch" }),
        serde_json::json!({ "action": "step_over", "session_id": "empty-named-launch" }),
        serde_json::json!({ "action": "step_in", "session_id": "empty-named-launch" }),
        serde_json::json!({ "action": "step_out", "session_id": "empty-named-launch" }),
        serde_json::json!({ "action": "write_memory", "session_id": "empty-named-launch", "memory_reference": "0x1000", "data": "AA==" }),
        serde_json::json!({ "action": "custom_request", "session_id": "empty-named-launch", "command": "noop" }),
    ];
    for args in code_running_actions {
        let refused = tool
            .execute(
                make_invocation(session, 5, args.clone(), Vec::new()),
                make_ctx(5),
            )
            .await
            .expect_err(&format!(
                "unconfined code-running action {args} must fail closed on empty grants"
            ));
        assert!(
            matches!(&refused, SdkError::CapabilityDenied(reason) if reason.contains("not sandboxed")),
            "expected not-sandboxed denial for {args}, got {refused:?}"
        );
    }

    // Providing descriptor capabilities explicitly admits code-running actions on the session.
    tool.execute(
        make_invocation(
            session,
            6,
            serde_json::json!({
                "action": "evaluate",
                "session_id": "empty-named-launch",
                "expression": "counter + 1",
                "context": "watch"
            }),
            descriptor_caps,
        ),
        make_ctx(6),
    )
    .await
    .expect("unconfined evaluate(watch) succeeds with explicit descriptor capabilities");

    tool.shutdown_all().await;
}

#[tokio::test]
async fn launch_and_attach_reject_debug_control_and_wrong_program_handles() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app"), b"bin").expect("write app");

    let mut cfg = DapToolConfig::new(tmp.path()).with_adapter(adapter(
        "free",
        &["free"],
        DapExecutionMode::CleanEnvProcess,
    ));
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        cfg = cfg.with_adapter(adapter("boxed", &[], DapExecutionMode::OsConfined));
    }
    let tool = DapTool::new(cfg);
    let session = SessionId::new(47);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let host_fs_write = CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new(oms_contracts::HOST_FILESYSTEM_HANDLE).unwrap(),
        subpath: None,
        max_write_bytes: None,
    };
    let spawn = |handles: &[&str], allow_network: bool| CapabilitySpec::ProcessSpawn {
        allowed_program_handles: handles
            .iter()
            .map(|handle| ResourceHandleId::new(*handle).unwrap())
            .collect(),
        allow_network,
    };

    // 1. Unconfined launch/attach must reject `debug-control`, wrong, empty, and split handles,
    //    and succeed only when `dap-adapter` is granted on a network-enabled ProcessSpawn.
    let launch_free = serde_json::json!({
        "action": "launch",
        "session_id": "free-handle-launch",
        "adapter": "free",
        "program": "app",
        "stop_on_entry": true
    });
    let attach_free = serde_json::json!({
        "action": "attach",
        "session_id": "free-handle-attach",
        "adapter": "free",
        "pid": 1234
    });

    let rejected_unconfined_sets = [
        (
            "debug_control_only",
            vec![
                spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], true),
                host_fs_write.clone(),
                ws_read.clone(),
            ],
        ),
        (
            "wrong_program_handle",
            vec![
                spawn(&["other-program"], true),
                host_fs_write.clone(),
                ws_read.clone(),
            ],
        ),
        (
            "empty_program_handles",
            vec![spawn(&[], true), host_fs_write.clone(), ws_read.clone()],
        ),
        (
            "split_adapter_no_net_and_debug_control_net",
            vec![
                spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], false),
                spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], true),
                host_fs_write.clone(),
                ws_read.clone(),
            ],
        ),
    ];

    for (label, args) in [("launch", &launch_free), ("attach", &attach_free)] {
        for (grant_name, grants) in &rejected_unconfined_sets {
            let refused = tool
                .execute(
                    make_invocation(session, 1, args.clone(), grants.clone()),
                    make_ctx(1),
                )
                .await
                .expect_err(&format!("unconfined {label} must reject `{grant_name}`"));
            assert!(
                matches!(refused, SdkError::CapabilityDenied(_)),
                "expected CapabilityDenied for unconfined {label} with {grant_name}, got {refused:?}"
            );
        }
    }

    // 2. Confined launch/attach must also reject `debug-control`, wrong, and empty handles,
    //    and accept `dap-adapter` explicitly.
    if ADAPTER_MODE == DapExecutionMode::OsConfined {
        let launch_boxed = serde_json::json!({
            "action": "launch",
            "session_id": "boxed-handle-launch",
            "adapter": "boxed",
            "program": "app",
            "stop_on_entry": true
        });
        let attach_boxed = serde_json::json!({
            "action": "attach",
            "session_id": "boxed-handle-attach",
            "adapter": "boxed",
            "pid": 1234
        });

        let rejected_confined_sets = [
            (
                "debug_control_only",
                vec![
                    spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], false),
                    ws_read.clone(),
                ],
            ),
            (
                "wrong_program_handle",
                vec![spawn(&["other-program"], false), ws_read.clone()],
            ),
            (
                "empty_program_handles",
                vec![spawn(&[], false), ws_read.clone()],
            ),
        ];

        for (label, args) in [("launch", &launch_boxed), ("attach", &attach_boxed)] {
            for (grant_name, grants) in &rejected_confined_sets {
                let refused = tool
                    .execute(
                        make_invocation(session, 2, args.clone(), grants.clone()),
                        make_ctx(2),
                    )
                    .await
                    .expect_err(&format!("confined {label} must reject `{grant_name}`"));
                assert!(
                    matches!(
                        &refused,
                        SdkError::CapabilityDenied(reason)
                            if reason.contains(oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE)
                    ),
                    "expected dap-adapter denial for confined {label} with {grant_name}, got {refused:?}"
                );
            }
        }

        let confined_adapter_grants = vec![
            spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], false),
            ws_read.clone(),
        ];
        tool.execute(
            make_invocation(session, 3, launch_boxed, confined_adapter_grants.clone()),
            make_ctx(3),
        )
        .await
        .expect("confined launch succeeds with dap-adapter handle");
        tool.execute(
            make_invocation(session, 4, attach_boxed, confined_adapter_grants),
            make_ctx(4),
        )
        .await
        .expect("confined attach succeeds with dap-adapter handle");

        // Non-spawning debug control on the confined session still accepts `debug-control`.
        tool.execute(
            make_invocation(
                session,
                5,
                serde_json::json!({
                    "action": "set_breakpoint",
                    "session_id": "boxed-handle-launch",
                    "file": "app",
                    "line": 1
                }),
                vec![
                    spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], false),
                    ws_read.clone(),
                ],
            ),
            make_ctx(5),
        )
        .await
        .expect("confined set_breakpoint still accepts debug-control handle");
    }

    // 3. Unconfined launch and attach succeed with `dap-adapter` + allow_network + host write.
    let unconfined_adapter_grants = vec![
        spawn(&[oms_tool_dap::DAP_ADAPTER_PROGRAM_HANDLE], true),
        host_fs_write.clone(),
        ws_read.clone(),
    ];
    tool.execute(
        make_invocation(session, 6, launch_free, unconfined_adapter_grants.clone()),
        make_ctx(6),
    )
    .await
    .expect("unconfined launch succeeds with dap-adapter handle");
    tool.execute(
        make_invocation(session, 7, attach_free, unconfined_adapter_grants),
        make_ctx(7),
    )
    .await
    .expect("unconfined attach succeeds with dap-adapter handle");

    // Non-spawning debug control on the unconfined session still accepts `debug-control` with
    // network + host write.
    tool.execute(
        make_invocation(
            session,
            8,
            serde_json::json!({
                "action": "set_breakpoint",
                "session_id": "free-handle-launch",
                "file": "app",
                "line": 1
            }),
            vec![
                spawn(&[oms_tool_dap::DEBUG_CONTROL_HANDLE], true),
                host_fs_write,
                ws_read,
            ],
        ),
        make_ctx(8),
    )
    .await
    .expect("unconfined set_breakpoint still accepts debug-control handle");

    tool.shutdown_all().await;
}
