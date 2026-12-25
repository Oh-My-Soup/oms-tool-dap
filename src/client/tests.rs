use std::{path::Path, time::Duration};

use serde_json::json;
use tokio::time::timeout;

use super::{fake_adapter::FakeAdapter, *};
use crate::framing::DapWireMessage;

/// Longer than any step here takes, and shorter than the request timeout.
const DEADLINE: Duration = Duration::from_secs(10);

fn connect(input_buffer: usize) -> (FakeAdapter, DapClient) {
    FakeAdapter::connect(input_buffer, DapClientConfig::for_workspace(Path::new("/")))
}

#[tokio::test]
async fn a_request_is_sent_to_its_end_if_its_call_is_cancelled() {
    let (mut adapter, client) = connect(16);
    tokio::select! {
        answer = client.send_request("pause", None, None) => {
            panic!("the request does not fit in the pipe: {answer:?}")
        }
        () = adapter.wait_for_input() => {}
    }

    let next = client.send_request("threads", None, None);
    let (answer, _) = tokio::join!(next, async {
        let (_, cancelled, _) = adapter.next_request().await.expect("a complete request");
        assert_eq!(cancelled, "pause");
        adapter.answer("threads", Ok(json!({}))).await
    });
    answer.expect("the session goes on");
}

#[tokio::test]
async fn a_cancelled_request_that_was_not_started_is_not_sent() {
    let (mut adapter, client) = connect(16);
    tokio::select! {
        answer = client.send_request("pause", None, None) => {
            panic!("the request does not fit in the pipe: {answer:?}")
        }
        () = adapter.wait_for_input() => {}
    }
    timeout(Duration::ZERO, client.send_request("continue", None, None))
        .await
        .expect_err("the pipe is still full");

    let next = client.send_request("threads", None, None);
    let (answer, _) = tokio::join!(next, async {
        let (_, started, _) = adapter.next_request().await.expect("a complete request");
        assert_eq!(started, "pause");
        adapter.answer("threads", Ok(json!({}))).await
    });
    answer.expect("the session goes on");
}

#[tokio::test]
async fn nothing_is_sent_after_a_request_that_the_adapter_does_not_read() {
    let (mut adapter, client) = connect_impatiently();
    timeout(DEADLINE, async {
        while !matches!(
            client.send_request("threads", None, None).await,
            Err(DapError::TransportClosed(_))
        ) {}
    })
    .await
    .expect("the pipe must be closed");
    assert_eq!(adapter.next_request().await, None);
}

/// A small pipe, and an adapter that has little time to read it.
fn connect_impatiently() -> (FakeAdapter, DapClient) {
    let mut config = DapClientConfig::for_workspace(Path::new("/"));
    config.request_timeout = Duration::from_millis(50);
    FakeAdapter::connect(16, config)
}

/// Without a call that notices it.
async fn assert_connection_ends(client: &DapClient) {
    let ended = client.wait_for_stop_or_terminate(0, DEADLINE).await;
    assert!(
        matches!(&ended, Err(DapError::ConnectionLost(_))),
        "{ended:?}"
    );
    let error = client.send_request("threads", None, None).await;
    assert!(
        matches!(&error, Err(DapError::TransportClosed(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_reply_that_the_adapter_does_not_read_ends_the_connection() {
    let (mut adapter, client) = connect_impatiently();
    adapter
        .send(&DapWireMessage::Request {
            seq: 1,
            command: "runInTerminal".to_owned(),
            arguments: None,
        })
        .await;
    assert_connection_ends(&client).await;
    assert_eq!(adapter.next_request().await, None);
}

#[tokio::test]
async fn an_adapter_that_closes_only_its_input_ends_the_connection() {
    let (adapter, client) = connect_impatiently();
    let _output = adapter.close_input();
    client
        .send_request("threads", None, None)
        .await
        .expect_err("no input");
    assert_connection_ends(&client).await;
}

#[tokio::test]
async fn an_adapter_that_does_not_read_blocks_neither_events_nor_the_end() {
    let (mut adapter, client) = connect(16);
    for seq in 1..=3 {
        adapter
            .send(&DapWireMessage::Request {
                seq,
                command: "runInTerminal".to_owned(),
                arguments: None,
            })
            .await;
    }
    adapter
        .send_event("stopped", json!({ "reason": "entry" }))
        .await;

    assert_stops(&client).await;
    timeout(DEADLINE, client.disconnect_and_kill(true))
        .await
        .expect("the end must not wait for the adapter")
        .expect("disconnect");
}

#[tokio::test]
async fn many_requests_at_once_do_not_end_the_connection() {
    let (mut adapter, client) = connect(64 * 1024);
    for seq in 1..=200 {
        adapter
            .send(&DapWireMessage::Request {
                seq,
                command: "runInTerminal".to_owned(),
                arguments: None,
            })
            .await;
    }
    adapter
        .send_event("stopped", json!({ "reason": "entry" }))
        .await;
    assert_stops(&client).await;
}

async fn assert_stops(client: &DapClient) {
    let stop = client.wait_for_stop_or_terminate(0, DEADLINE).await;
    assert_eq!(
        stop.expect("the connection is open"),
        (DapSessionStatus::Stopped, false)
    );
}

#[tokio::test]
async fn disconnecting_wakes_up_everybody_who_waits() {
    let (_adapter, client) = connect(4096);
    let everybody = async {
        tokio::join!(
            client.send_request("continue", None, None),
            client.wait_for_stop_or_terminate(0, 2 * DEADLINE),
            client.disconnect_and_kill(true),
        )
    };
    let (answer, ended, disconnected) = timeout(DEADLINE, everybody)
        .await
        .expect("nobody may wait for the timeout of a request");
    assert!(
        matches!(&answer, Err(DapError::ConnectionLost(_))),
        "{answer:?}"
    );
    assert!(
        matches!(&ended, Err(DapError::ConnectionLost(_))),
        "{ended:?}"
    );
    disconnected.expect("disconnect");
}

#[tokio::test]
async fn reverse_run_in_terminal_remains_denied_when_start_debugging_handler_is_active() {
    let (mut adapter, client) = connect(4096);
    client.set_start_debugging_handler(Arc::new(|_args| {
        Box::pin(async { Ok(json!({ "started": true })) })
    }));

    // `runInTerminal` MUST still be denied fail-closed.
    adapter
        .send(&DapWireMessage::Request {
            seq: 11,
            command: "runInTerminal".to_owned(),
            arguments: Some(json!({ "args": ["/bin/sh", "-c", "id"] })),
        })
        .await;
    let denial = adapter
        .next_message()
        .await
        .expect("denial response for runInTerminal");
    assert!(
        matches!(
            denial,
            DapWireMessage::Response {
                request_seq: 11,
                success: false,
                ref command,
                ..
            } if command == "runInTerminal"
        ),
        "{denial:?}"
    );

    // `startDebugging` routes through the installed handler and returns success.
    adapter
        .send(&DapWireMessage::Request {
            seq: 12,
            command: "startDebugging".to_owned(),
            arguments: Some(json!({ "request": "attach", "configuration": {} })),
        })
        .await;
    let accepted = adapter
        .next_message()
        .await
        .expect("response for startDebugging");
    assert!(
        matches!(
            accepted,
            DapWireMessage::Response {
                request_seq: 12,
                success: true,
                ref command,
                ..
            } if command == "startDebugging"
        ),
        "{accepted:?}"
    );
}
