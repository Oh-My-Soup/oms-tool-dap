//! Unit tests for [`DapClient`] request framing, cancellation, disconnect, and reverse-request
//! handling.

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

#[test]
fn parse_announced_port_extracts_standard_adapter_banners_and_rejects_zero() {
    use super::transport::parse_announced_port;

    assert_eq!(parse_announced_port("Listening on port 4711\n"), Some(4711));
    assert_eq!(
        parse_announced_port("Debug server listening at 127.0.0.1:51234\n"),
        Some(51234)
    );
    assert_eq!(
        parse_announced_port("DAP server listening at: 127.0.0.1:39001\n"),
        Some(39001)
    );
    assert_eq!(parse_announced_port("Listening on port 0\n"), None);
    assert_eq!(parse_announced_port("no port here\n"), None);
    assert_eq!(
        parse_announced_port("error: failed binding 127.0.0.1:4711: address already in use\n"),
        None
    );
    assert_eq!(
        parse_announced_port("failed to listen on port 4711\n"),
        None
    );
}

#[tokio::test]
async fn dropping_client_aborts_inflight_start_debugging_reverse_tasks() {
    use tokio::sync::oneshot;

    struct SignalOnDrop(Option<oneshot::Sender<()>>);
    impl Drop for SignalOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _sent = tx.send(());
            }
        }
    }

    let (mut adapter, client) = connect(4096);
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
    let started_slot = std::sync::Mutex::new(Some(started_tx));
    let dropped_slot = std::sync::Mutex::new(Some(dropped_tx));

    client.set_start_debugging_handler(Arc::new(move |_args| {
        let started = started_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let dropped = dropped_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let _guard = SignalOnDrop(dropped);
            if let Some(tx) = started {
                let _sent = tx.send(());
            }
            std::future::pending::<Result<Value, DapError>>().await
        })
    }));

    adapter
        .send(&DapWireMessage::Request {
            seq: 99,
            command: "startDebugging".to_owned(),
            arguments: Some(json!({ "request": "attach", "configuration": {} })),
        })
        .await;

    timeout(DEADLINE, started_rx)
        .await
        .expect("reverse task must start")
        .expect("started signal");

    // Drop the client WITHOUT calling `disconnect_and_kill()`.
    drop(client);

    timeout(Duration::from_secs(2), dropped_rx)
        .await
        .expect("in-flight startDebugging task must be aborted promptly on Drop")
        .expect("drop guard signaled");
}

#[test]
fn ensure_tcp_port_available_rejects_already_bound_loopback_port() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let busy_port = listener.local_addr().expect("local addr").port();
    let busy_target = format!("127.0.0.1:{busy_port}");

    let err = transport::ensure_tcp_port_available(&busy_target)
        .expect_err("already-bound TCP port must be rejected fail-closed");
    assert!(
        matches!(&err, DapError::TransportClosed(msg) if msg.contains("already in use")),
        "{err:?}"
    );

    drop(listener);
    transport::ensure_tcp_port_available(&busy_target)
        .expect("freed TCP port must pass availability check");
}

#[tokio::test]
async fn tcp_stdout_banner_scanner_waits_for_complete_line_on_split_port_digits() {
    use tokio::io::AsyncWriteExt;

    // Bind a real ephemeral listener and stream its port split across two writes so a torn read
    // inside the port digits cannot return the truncated prefix.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let actual_port = listener.local_addr().expect("local addr").port();
    let port_str = actual_port.to_string();
    let split_at = port_str.len() / 2;
    let (prefix_ref, suffix_ref) = port_str.split_at(split_at);
    let prefix = prefix_ref.to_owned();
    let suffix = suffix_ref.to_owned();

    let (mut banner_tx, banner_rx) = tokio::io::duplex(256);
    let write_task = tokio::spawn(async move {
        let first = format!("Debug server listening at 127.0.0.1:{prefix}");
        banner_tx
            .write_all(first.as_bytes())
            .await
            .expect("write 1");
        banner_tx.flush().await.expect("flush 1");
        tokio::time::sleep(Duration::from_millis(30)).await;
        let second = format!("{suffix}\n");
        banner_tx
            .write_all(second.as_bytes())
            .await
            .expect("write 2");
        banner_tx.flush().await.expect("flush 2");
        banner_tx
    });
    let accept_task = tokio::spawn(async move { listener.accept().await });

    let process = SupervisedAdapterProcess::ConnectedOnly { unconfined: true };
    let (_stream, discovered_port, drain_handle) = transport::wait_for_tcp_adapter_and_connect(
        "127.0.0.1",
        None,
        false,
        Some(banner_rx),
        &process,
        Duration::from_secs(5),
    )
    .await
    .expect("must discover complete port across split chunks");
    assert_eq!(discovered_port, actual_port);
    if let Some(handle) = drain_handle {
        handle.abort();
    }
    let _kept_writer = write_task.await.expect("writer task");
    let _accepted = accept_task.await.expect("accept task").expect("accept ok");
}

#[cfg(unix)]
#[test]
fn private_unix_socket_directory_enforces_owner_only_mode_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let owned = transport::allocate_private_socket_dir().expect("allocate private socket dir");
    let dir = owned.dir().to_path_buf();
    let sock = owned.socket_path().to_path_buf();

    assert_ne!(dir, std::env::temp_dir());
    assert_ne!(dir, Path::new("/tmp"));
    assert_eq!(sock.parent(), Some(dir.as_path()));
    assert!(dir.is_dir());

    let meta = std::fs::symlink_metadata(&dir).expect("stat private dir");
    assert!(!meta.file_type().is_symlink());
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o700,
        "private socket directory must be 0700"
    );

    std::fs::write(&sock, b"").expect("placeholder file");
    owned.cleanup();
    assert!(!sock.exists(), "socket file must be cleaned up");
    assert!(!dir.exists(), "private socket directory must be cleaned up");
}

#[test]
fn parse_announced_port_ignores_timestamps_trailing_colons_and_non_word_substrings() {
    use super::transport::parse_announced_port;

    assert_eq!(
        parse_announced_port("[12:34:56] Listening on port 45678\n"),
        Some(45678)
    );
    assert_eq!(
        parse_announced_port("Listening at 127.0.0.1:45678 (pid: 9999)\n"),
        Some(45678)
    );
    assert_eq!(
        parse_announced_port("[12:34:56] Listening at [::1]:45678 (pid: 9999)\n"),
        Some(45678)
    );
    assert_eq!(
        parse_announced_port("[12:34:56] Listening on 10.0.0.5:45678 (pid: 9999)\n"),
        Some(45678)
    );
    assert_eq!(
        parse_announced_port("[12:34:56] Listening on port: 45678 (pid: 9999)\n"),
        Some(45678)
    );
    assert_eq!(
        parse_announced_port("[12:34:56] Server ready (pid: 9999)\n"),
        None
    );
    assert_eq!(parse_announced_port("report: 1234 listening\n"), None);
    assert_eq!(parse_announced_port("Listening on port 123abc\n"), None);
    assert_eq!(parse_announced_port("Listening on port 12.34\n"), None);
}

#[cfg(unix)]
#[test]
fn owned_unix_socket_refuses_directory_swap_during_verify_and_cleanup() {
    let victim = tempfile::tempdir().expect("victim tempdir");
    let victim_file = victim.path().join("s.sock");
    std::fs::write(&victim_file, b"keep-me").expect("write victim file");

    let owned = transport::allocate_private_socket_dir().expect("allocate private socket dir");
    let dir = owned.dir().to_path_buf();
    owned
        .verify_dir_identity("connect_dap_unix_socket")
        .expect("freshly allocated dir must verify");

    // Simulate an attacker swapping the directory with a symlink to `victim`.
    std::fs::remove_dir(&dir).expect("remove allocated dir");
    std::os::unix::fs::symlink(victim.path(), &dir).expect("swap symlink");

    let verify_err = owned
        .verify_dir_identity("connect_dap_unix_socket")
        .expect_err("swapped symlink dir must fail verification");
    assert!(
        matches!(verify_err, DapError::CapabilityDenied { .. }),
        "unexpected error: {verify_err:?}"
    );

    // Cleanup must refuse to follow the symlink and leave victim untouched.
    owned.cleanup();
    assert!(
        victim_file.exists(),
        "cleanup must never unlink files inside a swapped symlink target"
    );
    std::fs::remove_file(&dir).expect("remove test symlink");
}
