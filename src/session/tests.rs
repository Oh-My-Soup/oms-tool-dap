//! Unit tests for [`DapSessionManager`] execution state transitions, disconnect handling, and
//! child-session tree teardown.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize},
    },
    time::Duration,
};

use oms_contracts::SessionId;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::{DapExecutionMode, DapSessionManager, ManagedDapSession};
use crate::{
    client::{DapClient, DapClientConfig, fake_adapter::FakeAdapter},
    error::DapError,
    framing::DapWireMessage,
    types::DapSessionStatus,
};

const CALLER: SessionId = SessionId::new(1);

/// Longer than any step here takes.
const DEADLINE: Duration = Duration::from_secs(10);

fn manager() -> DapSessionManager {
    let workspace = std::env::temp_dir();
    DapSessionManager::new(
        &workspace,
        DapClientConfig::for_workspace(&workspace),
        DapExecutionMode::OsConfined,
    )
    .expect("session manager")
}

/// `program` is `None` for a session that attached to one.
async fn register(
    mgr: &DapSessionManager,
    dap_session_id: &str,
    program: Option<&str>,
    client: DapClient,
) {
    let session = Arc::new(ManagedDapSession {
        dap_session_id: dap_session_id.to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: PathBuf::from("/"),
        program: program.map(PathBuf::from),
        client: Arc::new(client),
        parent_session_id: None,
        root_session_id: dap_session_id.to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: Arc::new(Mutex::new(())),
        ready_for_breakpoints: AtomicBool::new(true),
    });
    mgr.register_session(&session).await.expect("a free ID");
}

fn connect() -> (FakeAdapter, DapClient) {
    FakeAdapter::connect(4096, DapClientConfig::for_workspace(Path::new("/")))
}

/// A stopped session whose adapter the test plays.
async fn stopped_session(mgr: &DapSessionManager) -> FakeAdapter {
    let (mut adapter, client) = connect();
    adapter
        .send_event("stopped", json!({ "reason": "breakpoint", "threadId": 4 }))
        .await;
    let stop = client
        .wait_for_stop_or_terminate(0, DEADLINE)
        .await
        .expect("the adapter is there");
    assert_eq!(stop, (DapSessionStatus::Stopped, false));
    register(mgr, "stopped", Some("/app"), client).await;
    adapter
}

#[tokio::test]
async fn a_refused_resume_leaves_the_program_stopped() {
    let mgr = manager();
    let mut adapter = stopped_session(&mgr).await;
    let (resumed, _) = tokio::join!(
        mgr.continue_exec(CALLER, None, Some(9), Duration::ZERO),
        adapter.answer("continue", Err("no thread 9")),
    );
    assert!(
        matches!(&resumed, Err(DapError::AdapterCommandFailed { .. })),
        "{resumed:?}"
    );
    let listed = mgr.list_sessions(CALLER).await;
    assert_eq!(listed[0].status, DapSessionStatus::Stopped);
    assert_eq!(listed[0].stop_reason.as_deref(), Some("breakpoint"));
}

#[tokio::test]
async fn a_running_program_has_no_stop_reason() {
    let mgr = manager();
    let mut adapter = stopped_session(&mgr).await;
    let (resumed, _) = tokio::join!(
        mgr.continue_exec(CALLER, None, None, Duration::ZERO),
        adapter.answer("continue", Ok(json!({}))),
    );
    let resumed = resumed.expect("continue");
    assert!(resumed.timed_out);
    assert_eq!(resumed.state, DapSessionStatus::Running);
    assert_eq!(resumed.snapshot.stop_reason, None);
}

#[tokio::test]
async fn the_answer_to_a_cancelled_resume_still_counts() {
    for (answer, status, stop_reason) in [
        (
            Err("no thread 4"),
            DapSessionStatus::Stopped,
            Some("breakpoint"),
        ),
        (Ok(json!({})), DapSessionStatus::Running, None),
    ] {
        let mgr = manager();
        let mut adapter = stopped_session(&mgr).await;
        tokio::select! {
            resumed = mgr.continue_exec(CALLER, None, None, DEADLINE) => {
                panic!("nobody has read the answer yet: {resumed:?}")
            }
            _ = adapter.answer("continue", answer) => {}
        }

        // Answers are read in their order.
        let (threads, _) = tokio::join!(
            mgr.threads(CALLER, None),
            adapter.answer("threads", Ok(json!({ "threads": [] }))),
        );
        threads.expect("the session goes on");
        let listed = mgr.list_sessions(CALLER).await;
        assert_eq!(listed[0].status, status);
        assert_eq!(listed[0].stop_reason.as_deref(), stop_reason);
    }
}

#[tokio::test]
async fn a_stop_that_comes_before_the_answer_to_a_resume_counts() {
    let mgr = manager();
    let mut adapter = stopped_session(&mgr).await;
    let (resumed, ()) = tokio::join!(mgr.step_over(CALLER, None, None, DEADLINE), async {
        let (request_seq, command, _) = adapter.next_request().await.expect("a request");
        adapter
            .send_event("stopped", json!({ "reason": "step" }))
            .await;
        adapter
            .send(&DapWireMessage::Response {
                seq: 0,
                request_seq,
                success: true,
                command,
                message: None,
                body: None,
            })
            .await;
    });
    let resumed = resumed.expect("next");
    assert_eq!(resumed.state, DapSessionStatus::Stopped);
    assert_eq!(resumed.snapshot.stop_reason.as_deref(), Some("step"));
}

#[tokio::test]
async fn a_lost_connection_is_not_the_end_of_the_program() {
    for command in ["continue", "pause"] {
        for has_terminated in [true, false] {
            let mgr = manager();
            let mut adapter = stopped_session(&mgr).await;
            let play = async {
                adapter.answer(command, Ok(json!({}))).await;
                if has_terminated {
                    adapter.send_event("terminated", json!({})).await;
                }
                drop(adapter);
            };
            let result = if command == "pause" {
                let (paused, ()) = tokio::join!(mgr.pause(CALLER, None, None, DEADLINE), play);
                paused.map(|summary| summary.status)
            } else {
                let (resumed, ()) =
                    tokio::join!(mgr.continue_exec(CALLER, None, None, DEADLINE), play);
                resumed.map(|outcome| outcome.state)
            };
            if has_terminated {
                let status = result.expect("the adapter said what happened");
                assert_eq!(status, DapSessionStatus::Terminated);
            } else {
                assert!(
                    matches!(&result, Err(DapError::ConnectionLost(_))),
                    "{command}: {result:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_answer_that_cannot_be_read_is_not_an_empty_list() {
    let mgr = manager();
    let mut adapter = stopped_session(&mgr).await;
    let (threads, _) = tokio::join!(
        mgr.threads(CALLER, None),
        adapter.answer(
            "threads",
            Ok(json!({ "threads": [{ "id": -1, "name": "x" }] }))
        ),
    );
    assert!(
        matches!(&threads, Err(DapError::Protocol(reason)) if reason.contains("threads")),
        "{threads:?}"
    );
}

#[tokio::test]
async fn only_a_launched_program_ends_with_its_session() {
    for (program, is_ended) in [(Some("/app"), true), (None, false)] {
        let mgr = manager();
        let (mut adapter, client) = connect();
        register(&mgr, "one", program, client).await;
        let (left, arguments) = tokio::join!(
            mgr.leave(CALLER, None),
            adapter.answer("disconnect", Ok(Value::Null)),
        );
        left.expect("disconnect");
        assert_eq!(arguments["terminateDebuggee"], is_ended);

        let (mut adapter, client) = connect();
        register(&mgr, "two", program, client).await;
        let ((), arguments) = tokio::join!(
            mgr.shutdown_all(),
            adapter.answer("disconnect", Ok(Value::Null)),
        );
        assert_eq!(arguments["terminateDebuggee"], is_ended);
    }
}

#[tokio::test]
async fn disconnect_removes_the_session_when_the_kill_fails() {
    let mgr = manager();
    for (name, kill_fails) in [("healthy", false), ("failing", true)] {
        let client = DapClient::without_adapter(kill_fails);
        register(&mgr, name, Some("/app"), client).await;
    }

    let error = mgr
        .disconnect(CALLER, None, true)
        .await
        .expect_err("the kill failure must be reported");
    assert!(matches!(&error, DapError::Io(reason) if reason == "injected kill failure"));

    let listed = mgr.list_sessions(CALLER).await;
    assert_eq!(listed.len(), 1, "the failed session must be gone");
    assert_eq!(listed[0].session_id, "healthy");

    let next = mgr
        .disconnect(CALLER, None, true)
        .await
        .expect("the remaining session must have become active");
    assert_eq!(next.session_id, "healthy");
}

#[tokio::test]
async fn teardown_of_failed_child_detaches_id_from_starting_parent() {
    let mgr = manager();
    let parent_client = DapClient::without_adapter(false);
    let child_client = DapClient::without_adapter(false);
    let tree_lock = Arc::new(Mutex::new(()));

    let parent = Arc::new(ManagedDapSession {
        dap_session_id: "starting-parent".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: PathBuf::from("/"),
        program: Some(PathBuf::from("/app")),
        client: Arc::new(parent_client),
        parent_session_id: None,
        root_session_id: "starting-parent".to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(vec!["starting-parent-child-1".to_owned()]),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: Arc::clone(&tree_lock),
        ready_for_breakpoints: AtomicBool::new(true),
    });
    let child = Arc::new(ManagedDapSession {
        dap_session_id: "starting-parent-child-1".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: PathBuf::from("/"),
        program: None,
        client: Arc::new(child_client),
        parent_session_id: Some("starting-parent".to_owned()),
        root_session_id: "starting-parent".to_owned(),
        depth: 1,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: tree_lock,
        ready_for_breakpoints: AtomicBool::new(false),
    });

    mgr.state
        .starting_parents
        .lock()
        .await
        .insert("starting-parent".to_owned(), Arc::clone(&parent));
    mgr.state
        .sessions
        .lock()
        .await
        .insert("starting-parent-child-1".to_owned(), child);

    // Simulate failed `start_child_debuggee` calling `teardown_subtree` while parent is still in
    // `starting_parents`.
    let (_, teardown_res) = mgr
        .state
        .teardown_subtree("starting-parent-child-1", false)
        .await
        .expect("child torn down");
    teardown_res.expect("teardown ok");

    assert!(
        parent.child_session_ids.lock().await.is_empty(),
        "failed child must be detached from starting parent's child_session_ids"
    );
    assert!(
        !mgr.state
            .sessions
            .lock()
            .await
            .contains_key("starting-parent-child-1")
    );

    // Once parent finishes registering, its summary must report zero dangling child IDs.
    mgr.register_session(&parent)
        .await
        .expect("register starting parent");
    let listed = mgr.list_sessions(CALLER).await;
    assert_eq!(listed.len(), 1);
    assert!(
        listed[0].child_session_ids.is_empty(),
        "parent summary must contain no dangling child IDs: {:?}",
        listed[0].child_session_ids
    );
}

#[tokio::test]
async fn concurrent_parent_and_child_breakpoint_mutations_converge_without_races() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("main.rs"), "fn main() {}\n").expect("write main.rs");
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::OsConfined,
    )
    .expect("manager");

    let (parent_adapter, parent_client) = connect();
    let (child_adapter, child_client) = connect();
    let tree_lock = Arc::new(Mutex::new(()));

    let parent = Arc::new(ManagedDapSession {
        dap_session_id: "bp-parent".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: tmp.path().to_path_buf(),
        program: Some(tmp.path().join("app")),
        client: Arc::new(parent_client),
        parent_session_id: None,
        root_session_id: "bp-parent".to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(vec!["bp-child".to_owned()]),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: Arc::clone(&tree_lock),
        ready_for_breakpoints: AtomicBool::new(true),
    });
    let child = Arc::new(ManagedDapSession {
        dap_session_id: "bp-child".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: tmp.path().to_path_buf(),
        program: None,
        client: Arc::new(child_client),
        parent_session_id: Some("bp-parent".to_owned()),
        root_session_id: "bp-parent".to_owned(),
        depth: 1,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: tree_lock,
        ready_for_breakpoints: AtomicBool::new(true),
    });
    mgr.register_session(&parent).await.expect("reg parent");
    mgr.register_session(&child).await.expect("reg child");

    // Drive both fake adapters to echo back every `setBreakpoints` request as verified.
    let serve = |mut adapter: FakeAdapter| async move {
        for _ in 0..2 {
            let (request_seq, command, args) = adapter.next_request().await.expect("bp request");
            assert_eq!(command, "setBreakpoints");
            let bps: Vec<Value> = args["breakpoints"]
                .as_array()
                .expect("breakpoints array")
                .iter()
                .enumerate()
                .map(|(idx, bp)| {
                    json!({
                        "id": idx + 1,
                        "verified": true,
                        "line": bp["line"]
                    })
                })
                .collect();
            adapter
                .send(&DapWireMessage::Response {
                    seq: 0,
                    request_seq,
                    success: true,
                    command,
                    message: None,
                    body: Some(json!({ "breakpoints": bps })),
                })
                .await;
        }
    };

    let (res_parent, res_child, (), ()) = tokio::join!(
        mgr.set_breakpoint(CALLER, Some("bp-parent"), "main.rs", 10, None, None),
        mgr.set_breakpoint(CALLER, Some("bp-child"), "main.rs", 20, None, None),
        serve(parent_adapter),
        serve(child_adapter),
    );
    res_parent.expect("parent breakpoint");
    res_child.expect("child breakpoint");

    let resolved_file = mgr
        .workspace()
        .resolve_contained_path("main.rs")
        .expect("main.rs");
    let parent_lines: Vec<u32> = parent
        .source_breakpoints
        .lock()
        .await
        .get(&resolved_file)
        .expect("parent bps")
        .iter()
        .map(|bp| bp.line)
        .collect();
    let child_lines: Vec<u32> = child
        .source_breakpoints
        .lock()
        .await
        .get(&resolved_file)
        .expect("child bps")
        .iter()
        .map(|bp| bp.line)
        .collect();
    assert_eq!(parent_lines, vec![10, 20]);
    assert_eq!(child_lines, vec![10, 20]);
}

#[test]
fn build_confinement_policy_disables_unix_sockets_even_when_network_enabled() {
    use oms_contracts::AuthorizationDomain;
    use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};

    use crate::policy::DapAdapterPrincipal;

    let tmp = tempfile::tempdir().expect("tempdir");
    let config = DapClientConfig::for_workspace(tmp.path());
    let mgr = DapSessionManager::new(tmp.path(), config.clone(), DapExecutionMode::OsConfined)
        .expect("manager");

    for allow_net in [false, true] {
        let mut flags = CapFlags::empty();
        flags.fs_read = true;
        flags.process_spawn = true;
        flags.network_connect = allow_net;
        flags.delegate = true;
        let caps = CapabilitySet {
            flags,
            resource_scope: ResourceScope::Single(5),
            secret_scope: ResourceScope::Empty,
        };
        let principal = DapAdapterPrincipal::attenuate(
            "mock",
            CALLER,
            AuthorizationDomain::new("dap-spawner-policy-check").expect("domain"),
            caps,
            caps,
        )
        .expect("attenuate");

        let policy = mgr.build_confinement_policy(
            Path::new("/usr/bin/true"),
            tmp.path(),
            &principal,
            &config,
        );
        assert_eq!(policy.allow_network, allow_net);
        assert!(
            !policy.allow_unix_sockets,
            "confinement policy must disable AF_UNIX sockets (allow_network={allow_net})"
        );
        principal
            .validate_confinement_policy(&policy)
            .expect("built policy must pass principal validation");
    }
}

#[tokio::test]
async fn child_breakpoint_replay_omits_unset_optional_fields_instead_of_null() {
    use crate::types::{
        DapBreakpointRecord, DapCapabilities, DapDataBreakpointAccessType, DapDataBreakpointRecord,
        DapFunctionBreakpointRecord, DapInstructionBreakpointRecord,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::OsConfined,
    )
    .expect("manager");

    let (_root_adapter, root_client) = connect();
    let (mut child_adapter, child_client) = connect();
    child_client
        .set_capabilities(DapCapabilities {
            supports_function_breakpoints: true,
            supports_instruction_breakpoints: true,
            supports_data_breakpoints: true,
            ..DapCapabilities::default()
        })
        .await;

    let tree_lock = Arc::new(Mutex::new(()));
    let mut source_bps = BTreeMap::new();
    source_bps.insert(
        tmp.path().join("main.rs"),
        vec![
            DapBreakpointRecord {
                id: Some(1),
                verified: true,
                line: 10,
                condition: None,
                hit_condition: None,
                message: None,
            },
            DapBreakpointRecord {
                id: Some(2),
                verified: true,
                line: 20,
                condition: Some("x > 1".to_owned()),
                hit_condition: Some("== 2".to_owned()),
                message: None,
            },
        ],
    );

    let root = Arc::new(ManagedDapSession {
        dap_session_id: "replay-root".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: tmp.path().to_path_buf(),
        program: Some(tmp.path().join("app")),
        client: Arc::new(root_client),
        parent_session_id: None,
        root_session_id: "replay-root".to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(vec!["replay-child".to_owned()]),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(source_bps),
        function_breakpoints: Mutex::new(vec![
            DapFunctionBreakpointRecord {
                id: Some(3),
                verified: true,
                name: "plain_fn".to_owned(),
                condition: None,
                hit_condition: None,
                message: None,
            },
            DapFunctionBreakpointRecord {
                id: Some(4),
                verified: true,
                name: "cond_fn".to_owned(),
                condition: Some("flag".to_owned()),
                hit_condition: Some("3".to_owned()),
                message: None,
            },
        ]),
        instruction_breakpoints: Mutex::new(vec![
            DapInstructionBreakpointRecord {
                id: Some(5),
                verified: true,
                instruction_reference: "0x401000".to_owned(),
                offset: None,
                condition: None,
                hit_condition: None,
                message: None,
            },
            DapInstructionBreakpointRecord {
                id: Some(6),
                verified: true,
                instruction_reference: "0x402000".to_owned(),
                offset: Some(4),
                condition: Some("r0 == 1".to_owned()),
                hit_condition: Some("2".to_owned()),
                message: None,
            },
        ]),
        data_breakpoints: Mutex::new(vec![
            DapDataBreakpointRecord {
                id: Some(7),
                verified: true,
                data_id: "watch:plain".to_owned(),
                access_type: None,
                condition: None,
                hit_condition: None,
                message: None,
            },
            DapDataBreakpointRecord {
                id: Some(8),
                verified: true,
                data_id: "watch:typed".to_owned(),
                access_type: Some(DapDataBreakpointAccessType::ReadWrite),
                condition: Some("v != 0".to_owned()),
                hit_condition: Some("1".to_owned()),
                message: None,
            },
        ]),
        tree_breakpoint_change: Arc::clone(&tree_lock),
        ready_for_breakpoints: AtomicBool::new(true),
    });

    let child = Arc::new(ManagedDapSession {
        dap_session_id: "replay-child".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: tmp.path().to_path_buf(),
        program: None,
        client: Arc::new(child_client),
        parent_session_id: Some("replay-root".to_owned()),
        root_session_id: "replay-root".to_owned(),
        depth: 1,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: tree_lock,
        ready_for_breakpoints: AtomicBool::new(false),
    });

    let serve_child = async {
        let src_args = child_adapter
            .answer(
                "setBreakpoints",
                Ok(json!({ "breakpoints": [{ "verified": true, "line": 10 }, { "verified": true, "line": 20 }] })),
            )
            .await;
        let fn_args = child_adapter
            .answer(
                "setFunctionBreakpoints",
                Ok(json!({ "breakpoints": [{ "verified": true }, { "verified": true }] })),
            )
            .await;
        let ins_args = child_adapter
            .answer(
                "setInstructionBreakpoints",
                Ok(json!({ "breakpoints": [{ "verified": true }, { "verified": true }] })),
            )
            .await;
        let data_args = child_adapter
            .answer(
                "setDataBreakpoints",
                Ok(json!({ "breakpoints": [{ "verified": true }, { "verified": true }] })),
            )
            .await;
        (src_args, fn_args, ins_args, data_args)
    };

    let ((), (src_args, fn_args, ins_args, data_args)) = tokio::join!(
        mgr.state.apply_root_breakpoints_to_child(&root, &child),
        serve_child
    );

    // Every `None` optional field must be OMITTED (never serialized as JSON `null`).
    let src_plain = src_args["breakpoints"][0].as_object().expect("src obj");
    assert_eq!(src_plain.get("line"), Some(&json!(10)));
    assert!(!src_plain.contains_key("condition"));
    assert!(!src_plain.contains_key("hitCondition"));

    let fn_plain = fn_args["breakpoints"][0].as_object().expect("fn obj");
    assert_eq!(fn_plain.get("name"), Some(&json!("plain_fn")));
    assert!(!fn_plain.contains_key("condition"));
    assert!(!fn_plain.contains_key("hitCondition"));
    let fn_cond = fn_args["breakpoints"][1].as_object().expect("fn cond obj");
    assert_eq!(fn_cond.get("condition"), Some(&json!("flag")));
    assert_eq!(fn_cond.get("hitCondition"), Some(&json!("3")));

    let ins_plain = ins_args["breakpoints"][0].as_object().expect("ins obj");
    assert_eq!(
        ins_plain.get("instructionReference"),
        Some(&json!("0x401000"))
    );
    assert!(!ins_plain.contains_key("offset"));
    assert!(!ins_plain.contains_key("condition"));
    assert!(!ins_plain.contains_key("hitCondition"));
    let ins_cond = ins_args["breakpoints"][1]
        .as_object()
        .expect("ins cond obj");
    assert_eq!(ins_cond.get("offset"), Some(&json!(4)));
    assert_eq!(ins_cond.get("condition"), Some(&json!("r0 == 1")));
    assert_eq!(ins_cond.get("hitCondition"), Some(&json!("2")));

    let data_plain = data_args["breakpoints"][0].as_object().expect("data obj");
    assert_eq!(data_plain.get("dataId"), Some(&json!("watch:plain")));
    assert!(!data_plain.contains_key("accessType"));
    assert!(!data_plain.contains_key("condition"));
    assert!(!data_plain.contains_key("hitCondition"));
    let data_typed = data_args["breakpoints"][1]
        .as_object()
        .expect("data typed obj");
    assert_eq!(data_typed.get("accessType"), Some(&json!("readWrite")));
    assert_eq!(data_typed.get("condition"), Some(&json!("v != 0")));
    assert_eq!(data_typed.get("hitCondition"), Some(&json!("1")));
}

#[tokio::test]
async fn aborted_start_debugging_mid_handshake_rolls_back_child_session_and_closes_socket() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use crate::framing::encode_dap_frame;

    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = DapSessionManager::new(
        tmp.path(),
        DapClientConfig::for_workspace(tmp.path()),
        DapExecutionMode::CleanEnvProcess,
    )
    .expect("session manager");

    // Local TCP listener playing both the parent DAP server and the child reconnect endpoint.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp listener");
    let port = listener.local_addr().expect("local addr").port();

    let (parent_client_res, parent_accept_res) = tokio::join!(
        DapClient::connect_tcp(
            "fake-tcp",
            "127.0.0.1",
            port,
            false,
            None,
            DapClientConfig::for_workspace(tmp.path()),
        ),
        listener.accept(),
    );
    let parent_client = Arc::new(parent_client_res.expect("connect parent tcp"));
    let (mut parent_server_sock, _) = parent_accept_res.expect("accept parent tcp");

    parent_client.set_start_debugging_handler(
        mgr.state
            .make_start_debugging_handler("parent-abort-test".to_owned()),
    );
    let parent = Arc::new(ManagedDapSession {
        dap_session_id: "parent-abort-test".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake-tcp".to_owned(),
        cwd: tmp.path().to_path_buf(),
        program: None,
        client: Arc::clone(&parent_client),
        parent_session_id: None,
        root_session_id: "parent-abort-test".to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: Arc::new(Mutex::new(())),
        ready_for_breakpoints: AtomicBool::new(true),
    });
    mgr.register_session(&parent)
        .await
        .expect("register parent");

    // Send a reverse `startDebugging` request from the parent adapter.
    let rev_req = DapWireMessage::Request {
        seq: 1,
        command: "startDebugging".to_owned(),
        arguments: Some(json!({
            "request": "attach",
            "configuration": { "name": "hung-child" }
        })),
    };
    let encoded = encode_dap_frame(&rev_req, 64 * 1024).expect("encode reverse request");
    parent_server_sock
        .write_all(&encoded)
        .await
        .expect("send startDebugging");

    // Accept the child connection and read its `initialize` frame without replying, pinning
    // `handle_start_debugging` inside `start_child_debuggee` AFTER child insertion.
    let (mut child_server_sock, _) = tokio::time::timeout(DEADLINE, listener.accept())
        .await
        .expect("accept child tcp timeout")
        .expect("accept child tcp");
    let mut init_buf = [0u8; 512];
    let n_read = tokio::time::timeout(DEADLINE, child_server_sock.read(&mut init_buf))
        .await
        .expect("read child initialize timeout")
        .expect("read child initialize");
    assert!(n_read > 0, "expected child initialize request");

    // Confirm the child session is registered while mid-handshake.
    let wait_inserted = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if mgr.list_sessions(CALLER).await.len() == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_inserted,
            "child session was not inserted before handshake"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Abruptly close the parent TCP stream (EOF) -> aborts in-flight `startDebugging` task!
    drop(parent_server_sock);

    // Rollback guard must remove the child session from `sessions` and `parent.child_session_ids`.
    let wait_cleaned = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let listed = mgr.list_sessions(CALLER).await;
        let child_ids = parent.child_session_ids.lock().await.clone();
        if listed.len() == 1 && child_ids.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_cleaned,
            "zombie child session survived parent EOF: listed={listed:?}, child_ids={child_ids:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The child TCP socket must also be closed (EOF observed on peer read, no socket leak).
    let mut drain = [0u8; 256];
    let eof_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = eof_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "child socket was not closed on rollback"
        );
        match tokio::time::timeout(remaining, child_server_sock.read(&mut drain)).await {
            Ok(Ok(0) | Err(_)) => break,
            Ok(Ok(_)) => {}
            Err(elapsed) => panic!("timed out waiting for child socket EOF: {elapsed}"),
        }
    }

    mgr.shutdown_all().await;
}

#[tokio::test]
async fn shutdown_all_prevents_concurrent_starting_session_from_resurrecting() {
    let mgr = manager();
    let session = Arc::new(ManagedDapSession {
        dap_session_id: "raced-start".to_owned(),
        owner_oms_session: CALLER,
        adapter_name: "fake".to_owned(),
        cwd: PathBuf::from("/"),
        program: None,
        client: Arc::new(DapClient::without_adapter(false)),
        parent_session_id: None,
        root_session_id: "raced-start".to_owned(),
        depth: 0,
        child_session_ids: Mutex::new(Vec::new()),
        pending_children: AtomicUsize::new(0),
        tearing_down: AtomicBool::new(false),
        source_breakpoints: Mutex::new(BTreeMap::new()),
        function_breakpoints: Mutex::new(Vec::new()),
        instruction_breakpoints: Mutex::new(Vec::new()),
        data_breakpoints: Mutex::new(Vec::new()),
        tree_breakpoint_change: Arc::new(Mutex::new(())),
        ready_for_breakpoints: AtomicBool::new(true),
    });

    // Simulate an in-flight `start_session` entry in `starting_parents`.
    mgr.state
        .starting_parents
        .lock()
        .await
        .insert(session.dap_session_id.clone(), Arc::clone(&session));

    // Concurrent `shutdown_all()` marks tearing_down, drains `starting_parents`, and kills adapter.
    mgr.shutdown_all().await;
    assert!(session.is_tearing_down());

    // Neither `register_starting_session` nor `register_session` may resurrect the killed session!
    let start_err = mgr
        .register_starting_session(&session)
        .await
        .expect_err("register_starting_session must reject torn-down session");
    assert!(
        matches!(start_err, DapError::TransportClosed(_)),
        "unexpected error: {start_err:?}"
    );
    let direct_err = mgr
        .register_session(&session)
        .await
        .expect_err("register_session must reject torn-down session");
    assert!(
        matches!(direct_err, DapError::TransportClosed(_)),
        "unexpected error: {direct_err:?}"
    );
    assert_eq!(
        mgr.list_sessions(CALLER).await,
        [] as [crate::types::DapSessionSummary; 0]
    );
    assert_eq!(*mgr.state.active_by_owner.lock().await, BTreeMap::new());
}
