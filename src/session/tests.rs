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
        breakpoint_change: Mutex::new(()),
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
