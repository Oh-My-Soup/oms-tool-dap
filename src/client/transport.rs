//! Localhost TCP (SSRF-safe by default) and Unix domain socket (`#[cfg(unix)]`) DAP transports
//! alongside stdio.

#[cfg(unix)]
mod unix_socket;

use std::{
    io::ErrorKind,
    net::{SocketAddr, TcpListener},
    path::Path,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    sync::oneshot,
    task::AbortHandle,
};

#[cfg(unix)]
pub use self::unix_socket::validate_unix_socket_path;
#[cfg(unix)]
pub(super) use self::unix_socket::{
    OwnedUnixSocket, allocate_private_socket_dir, connect_unix_stream,
    reject_existing_unix_socket_symlink, wait_for_unix_adapter_and_connect,
};
use super::SupervisedAdapterProcess;
use crate::error::DapError;

/// Default maximum wait time for a spawned TCP or Unix-socket adapter to begin accepting DAP
/// connections.
pub const DEFAULT_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Polling interval while waiting for a spawned TCP/UDS adapter socket to accept connections.
const SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Short grace window allowing a newly spawned TCP adapter to print its listening banner before
/// the first connect attempt when a fixed port was explicitly requested.
const TCP_BANNER_GRACE: Duration = Duration::from_millis(250);

/// Brief reap poll window after stdout EOF so an exiting child's exit status is captured cleanly.
const EXIT_REAP_POLL_ATTEMPTS: usize = 40;
const EXIT_REAP_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Sliding window cap while scanning adapter stdout for a TCP listening port banner.
const MAX_STDOUT_BANNER_BYTES: usize = 4096;

/// RAII guard that aborts an auxiliary background task on drop unless disarmed.
struct AbortOnDrop(Option<AbortHandle>);

impl AbortOnDrop {
    fn disarm(mut self) -> Option<AbortHandle> {
        self.0.take()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Validate a DAP TCP target `(host, port)`, enforcing `127.0.0.1` loopback-only connections by
/// default (`allow_non_loopback == false`) to prevent SSRF.
///
/// Returns the formatted `host:port` dial string suitable for [`TcpStream::connect`].
pub fn validate_dap_tcp_target(
    host: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<String, DapError> {
    if port == 0 {
        return Err(DapError::InvalidArgument(
            "DAP TCP `port` must be >= 1".to_owned(),
        ));
    }
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(DapError::InvalidArgument(
            "DAP TCP `host` must be 1..=255 characters".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(DapError::InvalidArgument(
            "DAP TCP `host` must not contain whitespace or control characters".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(DapError::InvalidArgument(
            "DAP TCP `host` must not start with `-`".to_owned(),
        ));
    }

    if !allow_non_loopback {
        if trimmed != "127.0.0.1" {
            return Err(DapError::CapabilityDenied {
                action: "connect_dap_tcp".to_owned(),
                reason: format!(
                    "DAP TCP transport restricts connections to `127.0.0.1` by default (SSRF protection); rejected host `{trimmed}`"
                ),
            });
        }
        return Ok(format!("127.0.0.1:{port}"));
    }

    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(DapError::InvalidArgument(format!(
            "DAP TCP `host` `{trimmed}` contains forbidden characters"
        )));
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    if bare == "0.0.0.0" || bare == "::" {
        return Err(DapError::CapabilityDenied {
            action: "connect_dap_tcp".to_owned(),
            reason: format!("DAP TCP transport forbids unspecified address `{trimmed}`"),
        });
    }
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        Ok(format!("[{trimmed}]:{port}"))
    } else {
        Ok(format!("{trimmed}:{port}"))
    }
}

/// Fail closed before spawning if an explicitly requested local TCP port is already held by an
/// unrelated listener, preventing a connect race if a slow-starting adapter exits with
/// `EADDRINUSE` after the banner grace window.
pub(super) fn ensure_tcp_port_available(target: &str) -> Result<(), DapError> {
    let Ok(addr) = target.parse::<SocketAddr>() else {
        return Ok(());
    };
    match TcpListener::bind(addr) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            Err(DapError::TransportClosed(format!(
                "TCP port `{target}` is already in use by another listener; refusing to spawn adapter"
            )))
        }
        Err(_) => Ok(()),
    }
}

/// Substitute `${port}` and `${socket}` placeholders in adapter CLI arguments.
pub(super) fn substitute_transport_args(
    args: &[String],
    port: Option<u16>,
    socket_path: Option<&Path>,
) -> Vec<String> {
    let port_text = port.map(|value| value.to_string());
    let socket_text = socket_path.map(|path| path.to_string_lossy().into_owned());
    args.iter()
        .map(|arg| {
            let mut rendered = arg.clone();
            if let Some(ref value) = port_text {
                rendered = rendered.replace("${port}", value);
            }
            if let Some(ref value) = socket_text {
                rendered = rendered.replace("${socket}", value);
            }
            rendered
        })
        .collect()
}

/// Connect directly to a DAP TCP endpoint, enforcing loopback-only SSRF protection unless
/// `allow_non_loopback` is explicitly set.
#[expect(
    clippy::cast_possible_truncation,
    reason = "connect timeouts are far below u64::MAX milliseconds; only reported in error text"
)]
pub(super) async fn connect_tcp_stream(
    host: &str,
    port: u16,
    allow_non_loopback: bool,
    timeout: Duration,
) -> Result<TcpStream, DapError> {
    let target = validate_dap_tcp_target(host, port, allow_non_loopback)?;
    let stream = tokio::time::timeout(timeout, TcpStream::connect(&target))
        .await
        .map_err(|_elapsed| DapError::Timeout {
            command: format!("tcp:connect({target})"),
            timeout_ms: timeout.as_millis() as u64,
        })?
        .map_err(|error| {
            DapError::Io(format!(
                "failed connecting DAP TCP socket `{target}`: {error}"
            ))
        })?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "TCP_NODELAY is a latency optimization; connection remains valid if unsupported"
    )]
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Poll `process.try_wait_exited()` briefly after stdout EOF so an exiting child's exit status is
/// observed even when pipe closure races slightly ahead of kernel process reap readiness.
async fn wait_briefly_for_exit(process: &SupervisedAdapterProcess) -> Option<String> {
    for attempt in 0..EXIT_REAP_POLL_ATTEMPTS {
        if let Some(exit_desc) = process.try_wait_exited().await {
            return Some(exit_desc);
        }
        if attempt + 1 < EXIT_REAP_POLL_ATTEMPTS {
            tokio::time::sleep(EXIT_REAP_POLL_INTERVAL).await;
        }
    }
    None
}

/// Drain a spawned TCP adapter's stdout (preventing pipe-buffer deadlock), optionally discover its
/// listening port from the stdout banner, fail fast if the child exits, and connect a bounded
/// `TcpStream`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "socket readiness timeouts are far below u64::MAX milliseconds"
)]
pub(super) async fn wait_for_tcp_adapter_and_connect<R>(
    host: &str,
    expected_port: Option<u16>,
    allow_non_loopback: bool,
    stdout: Option<R>,
    process: &SupervisedAdapterProcess,
    timeout: Duration,
) -> Result<(TcpStream, u16, Option<AbortHandle>), DapError>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let deadline = Instant::now() + timeout;
    let (drain_handle, mut port_rx) = match stdout {
        Some(reader) => {
            let (port_tx, port_rx) = oneshot::channel::<u16>();
            let handle = tokio::spawn(drain_tcp_stdout_for_port(reader, expected_port, port_tx))
                .abort_handle();
            (Some(handle), Some(port_rx))
        }
        None => (None, None),
    };
    let drain_guard = AbortOnDrop(drain_handle);

    let resolved_port = if let Some(port) = expected_port {
        let _validated = validate_dap_tcp_target(host, port, allow_non_loopback)?;
        // Wait briefly for the adapter to announce its pinned port on stdout (or exit/fail fast).
        if let Some(ref mut receiver) = port_rx {
            let grace_deadline = Instant::now() + TCP_BANNER_GRACE.min(timeout);
            loop {
                let remaining_grace = grace_deadline.saturating_duration_since(Instant::now());
                if remaining_grace.is_zero() {
                    if let Some(exit_desc) = process.try_wait_exited().await {
                        return Err(DapError::TransportClosed(format!(
                            "TCP DAP adapter {exit_desc} before accepting connections on `{host}:{port}`"
                        )));
                    }
                    break;
                }
                let slice = remaining_grace.min(SOCKET_POLL_INTERVAL);
                match tokio::time::timeout(slice, &mut *receiver).await {
                    Ok(Ok(_announced)) => {
                        port_rx = None;
                        break;
                    }
                    Ok(Err(_closed)) => {
                        port_rx = None;
                        if let Some(exit_desc) = wait_briefly_for_exit(process).await {
                            return Err(DapError::TransportClosed(format!(
                                "TCP DAP adapter {exit_desc} before accepting connections on `{host}:{port}`"
                            )));
                        }
                        break;
                    }
                    Err(_slice_elapsed) => {
                        if let Some(exit_desc) = process.try_wait_exited().await {
                            return Err(DapError::TransportClosed(format!(
                                "TCP DAP adapter {exit_desc} before accepting connections on `{host}:{port}`"
                            )));
                        }
                    }
                }
            }
        }
        port
    } else {
        let Some(ref mut receiver) = port_rx else {
            return Err(DapError::TransportClosed(
                "TCP DAP adapter missing stdout for dynamic port discovery".to_owned(),
            ));
        };
        let discovered = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DapError::Timeout {
                    command: "tcp:discover_port".to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let slice = remaining.min(SOCKET_POLL_INTERVAL);
            match tokio::time::timeout(slice, &mut *receiver).await {
                Ok(Ok(port)) => break port,
                Ok(Err(_closed)) => {
                    let detail = wait_briefly_for_exit(process).await.unwrap_or_else(|| {
                        "closed stdout before announcing a listening port".to_owned()
                    });
                    return Err(DapError::TransportClosed(format!(
                        "TCP DAP adapter {detail}"
                    )));
                }
                Err(_slice_elapsed) => {
                    if let Some(exit_desc) = process.try_wait_exited().await {
                        return Err(DapError::TransportClosed(format!(
                            "TCP DAP adapter {exit_desc} before announcing a listening port"
                        )));
                    }
                }
            }
        };
        port_rx = None;
        discovered
    };

    let target = validate_dap_tcp_target(host, resolved_port, allow_non_loopback)?;
    loop {
        if let Some(exit_desc) = process.try_wait_exited().await {
            return Err(DapError::TransportClosed(format!(
                "TCP DAP adapter {exit_desc} before accepting connections on `{target}`"
            )));
        }
        if let Some(ref mut receiver) = port_rx {
            match receiver.try_recv() {
                Ok(_announced) => {
                    port_rx = None;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    port_rx = None;
                    if let Some(exit_desc) = wait_briefly_for_exit(process).await {
                        return Err(DapError::TransportClosed(format!(
                            "TCP DAP adapter {exit_desc} before accepting connections on `{target}`"
                        )));
                    }
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DapError::Timeout {
                command: format!("tcp:connect({target})"),
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        let attempt_timeout = remaining.min(Duration::from_secs(2));
        if let Ok(Ok(stream)) =
            tokio::time::timeout(attempt_timeout, TcpStream::connect(&target)).await
        {
            // Verify our own spawned adapter did not already exit (e.g., EADDRINUSE while another
            // process already listened on an explicitly requested port).
            if let Some(exit_desc) = process.try_wait_exited().await {
                drop(stream);
                return Err(DapError::TransportClosed(format!(
                    "TCP DAP adapter {exit_desc}; refusing connection to `{target}`"
                )));
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "TCP_NODELAY is a latency optimization"
            )]
            let _ = stream.set_nodelay(true);
            return Ok((stream, resolved_port, drain_guard.disarm()));
        }
        let sleep_for =
            SOCKET_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

async fn drain_tcp_stdout_for_port<R>(
    mut reader: R,
    expected_port: Option<u16>,
    port_tx: oneshot::Sender<u16>,
) where
    R: AsyncRead + Unpin,
{
    let mut port_tx = Some(port_tx);
    let mut window = String::new();
    let mut chunk = [0u8; 1024];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                // On EOF, inspect any remaining non-newline-terminated banner text once.
                if port_tx.is_some() && !window.is_empty() {
                    let matched = match expected_port {
                        Some(port) => parse_announced_port(&window).filter(|&found| found == port),
                        None => parse_announced_port(&window),
                    };
                    if let Some(found_port) = matched {
                        if let Some(sender) = port_tx.take() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "caller may have already timed out or connected"
                            )]
                            let _ = sender.send(found_port);
                        }
                    }
                }
                break;
            }
            Ok(read) => {
                let Some(slice) = chunk.get(..read) else {
                    break;
                };
                if port_tx.is_some() {
                    window.push_str(&String::from_utf8_lossy(slice));
                    if window.len() > MAX_STDOUT_BANNER_BYTES {
                        let trim_start = window.len().saturating_sub(MAX_STDOUT_BANNER_BYTES / 2);
                        let mut cut = trim_start;
                        while cut < window.len() && !window.is_char_boundary(cut) {
                            cut = cut.saturating_add(1);
                        }
                        if let Some(tail) = window.get(cut..) {
                            window = tail.to_owned();
                        }
                    }

                    // Parse only complete newline-terminated lines while streaming so a split
                    // read inside port digits (e.g. `127.0.0.1:42` + `585\n`) never truncates
                    // the announced port number.
                    let complete_lines = window.rsplit_once('\n').map(|(prefix, _)| prefix);
                    let matched = match (expected_port, complete_lines) {
                        (Some(port), Some(lines)) => {
                            parse_announced_port(lines).filter(|&found| found == port)
                        }
                        (None, Some(lines)) => parse_announced_port(lines),
                        _ => None,
                    };
                    if let Some(found_port) = matched {
                        if let Some(sender) = port_tx.take() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "caller may have already timed out or connected"
                            )]
                            let _ = sender.send(found_port);
                        }
                    }
                }
            }
        }
    }
}

/// Extract a TCP listening port announced by common DAP servers such as `codelldb`
/// (`Listening on port 12345`), `js-debug-adapter` (`Debug server listening at 127.0.0.1:12345`),
/// or `dlv dap` (`DAP server listening at: 127.0.0.1:12345`).
///
/// Ignores error lines, bracketed timestamps (`[12:34:56]`), and unrelated trailing labels
/// (`(pid: 9999)`).
pub(super) fn parse_announced_port(banner: &str) -> Option<u16> {
    for line in banner.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("error") || lower.contains("failed") || lower.contains("already in use") {
            continue;
        }
        if let Some(port) = find_known_host_port(&lower) {
            return Some(port);
        }
        if let Some(port) = find_port_keyword_value(&lower) {
            return Some(port);
        }
        if lower.contains("listen") {
            if let Some(port) = find_ipv4_port(&lower) {
                return Some(port);
            }
        }
    }
    None
}

fn find_known_host_port(lower: &str) -> Option<u16> {
    const HOSTS: &[&str] = &["127.0.0.1:", "localhost:", "[::1]:", "0.0.0.0:", "[::]:"];
    let mut best: Option<(usize, u16)> = None;
    for host in HOSTS {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lower.get(search_from..).and_then(|slice| slice.find(host)) {
            let abs_idx = search_from.saturating_add(rel_idx);
            let boundary_ok = abs_idx == 0
                || lower
                    .as_bytes()
                    .get(abs_idx.saturating_sub(1))
                    .is_some_and(|&byte| {
                        !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
                    });
            let after_idx = abs_idx.saturating_add(host.len());
            if boundary_ok {
                if let Some(port) = lower.get(after_idx..).and_then(leading_u16_token) {
                    if best.is_none_or(|(best_idx, _)| abs_idx < best_idx) {
                        best = Some((abs_idx, port));
                    }
                }
            }
            search_from = after_idx;
        }
    }
    best.map(|(_, port)| port)
}

fn find_port_keyword_value(lower: &str) -> Option<u16> {
    let bytes = lower.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = lower
        .get(search_from..)
        .and_then(|slice| slice.find("port"))
    {
        let abs_idx = search_from.saturating_add(rel_idx);
        let after_word = abs_idx.saturating_add(4);
        let left_ok = abs_idx == 0
            || bytes
                .get(abs_idx.saturating_sub(1))
                .is_some_and(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'));
        let right_ok = bytes
            .get(after_word)
            .is_none_or(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'));
        if left_ok && right_ok {
            if let Some(rest) = lower.get(after_word..) {
                let after_ws = rest.trim_start_matches([' ', '\t']);
                let digits_start = after_ws
                    .strip_prefix(':')
                    .or_else(|| after_ws.strip_prefix('='))
                    .unwrap_or(after_ws)
                    .trim_start_matches([' ', '\t']);
                if let Some(port) = leading_u16_token(digits_start) {
                    return Some(port);
                }
            }
        }
        search_from = after_word;
    }
    None
}

fn find_ipv4_port(lower: &str) -> Option<u16> {
    for raw_token in lower.split_whitespace() {
        let token = raw_token.trim_matches(|ch: char| {
            matches!(ch, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'' | '.')
        });
        let Some((host_part, port_part)) = token.rsplit_once(':') else {
            continue;
        };
        if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
            if let Some(port) = leading_u16_token(port_part) {
                return Some(port);
            }
        }
    }
    None
}

fn leading_u16_token(text: &str) -> Option<u16> {
    let digit_len = text.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let tail = text.get(digit_len..).unwrap_or("");
    if let Some(&next_byte) = tail.as_bytes().first() {
        if next_byte.is_ascii_alphanumeric() || matches!(next_byte, b'_' | b':' | b'-') {
            return None;
        }
        if next_byte == b'.'
            && tail
                .as_bytes()
                .get(1)
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return None;
        }
    }
    let digits = text.get(..digit_len)?;
    digits.parse::<u16>().ok().filter(|&port| port >= 1)
}
