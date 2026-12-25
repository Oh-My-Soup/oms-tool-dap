//! Localhost TCP (SSRF-safe by default) and Unix domain socket (`#[cfg(unix)]`) DAP transports
//! alongside stdio.

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::AbortHandle,
};

use crate::error::DapError;

/// Default maximum wait time for a spawned TCP or Unix-socket adapter to begin accepting DAP
/// connections.
pub const DEFAULT_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Polling interval while waiting for a spawned TCP/UDS adapter socket to accept connections.
const SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Short grace window allowing a newly spawned TCP adapter to print its listening banner before
/// the first connect attempt.
const TCP_BANNER_GRACE: Duration = Duration::from_millis(250);

/// Sliding window cap while scanning adapter stdout for a TCP listening port banner.
const MAX_STDOUT_BANNER_BYTES: usize = 4096;

/// Conservative maximum byte length for a Unix domain socket path (`sun_path` is 104 bytes on
/// macOS and 108 bytes on Linux).
#[cfg(unix)]
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

#[cfg(unix)]
static NEXT_TEMP_SOCKET_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// Reserve an unused ephemeral TCP port on `127.0.0.1`.
pub(crate) async fn reserve_loopback_port() -> Result<u16, DapError> {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|error| DapError::Io(format!("failed reserving loopback TCP port: {error}")))?;
    let port = listener
        .local_addr()
        .map_err(|error| DapError::Io(format!("failed inspecting reserved TCP port: {error}")))?
        .port();
    drop(listener);
    Ok(port)
}

/// Substitute `${port}` and `${socket}` placeholders in adapter CLI arguments.
pub(crate) fn substitute_transport_args(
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
pub(crate) async fn connect_tcp_stream(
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

/// Drain a spawned TCP adapter's stdout (preventing pipe-buffer deadlock), optionally discover its
/// listening port from the stdout banner, and connect a bounded `TcpStream`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "socket readiness timeouts are far below u64::MAX milliseconds"
)]
pub(crate) async fn wait_for_tcp_adapter_and_connect<R>(
    host: &str,
    expected_port: Option<u16>,
    allow_non_loopback: bool,
    stdout: Option<R>,
    timeout: Duration,
) -> Result<(TcpStream, u16, Option<AbortHandle>), DapError>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let deadline = Instant::now() + timeout;
    let (port_tx, mut port_rx) = oneshot::channel::<u16>();

    let drain_handle = stdout.map(|reader| {
        tokio::spawn(drain_tcp_stdout_for_port(reader, expected_port, port_tx)).abort_handle()
    });

    let resolved_port = if let Some(port) = expected_port {
        let _validated = validate_dap_tcp_target(host, port, allow_non_loopback)?;
        // Wait briefly for the adapter to announce the reserved port on stdout, if it emits a banner.
        let grace = TCP_BANNER_GRACE.min(timeout);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "adapters that do not emit a listening banner still accept connections below"
        )]
        let _ = tokio::time::timeout(grace, &mut port_rx).await;
        port
    } else {
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::time::timeout(remaining, &mut port_rx)
            .await
            .map_err(|_elapsed| DapError::Timeout {
                command: "tcp:discover_port".to_owned(),
                timeout_ms: timeout.as_millis() as u64,
            })?
            .map_err(|_closed| {
                DapError::TransportClosed(
                    "TCP DAP adapter closed stdout before announcing a listening port".to_owned(),
                )
            })?
    };

    let target = validate_dap_tcp_target(host, resolved_port, allow_non_loopback)?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if let Some(handle) = drain_handle {
                handle.abort();
            }
            return Err(DapError::Timeout {
                command: format!("tcp:connect({target})"),
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        let attempt_timeout = remaining.min(Duration::from_secs(2));
        if let Ok(Ok(stream)) =
            tokio::time::timeout(attempt_timeout, TcpStream::connect(&target)).await
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "TCP_NODELAY is a latency optimization"
            )]
            let _ = stream.set_nodelay(true);
            return Ok((stream, resolved_port, drain_handle));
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
    let expected_text = expected_port.map(|port| port.to_string());
    let mut window = String::new();
    let mut chunk = [0u8; 1024];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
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

                    let matched = match (expected_port, expected_text.as_deref()) {
                        (Some(port), Some(needle)) if window.contains(needle) => Some(port),
                        (None, _) => parse_announced_port(&window),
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
/// (`Listening on port 12345`) or `js-debug-adapter` (`Debug server listening at 127.0.0.1:12345`).
pub(crate) fn parse_announced_port(banner: &str) -> Option<u16> {
    for line in banner.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some((_, after_colon)) = line.rsplit_once(':') {
            if let Some(port) = leading_u16(after_colon.trim()) {
                if lower.contains("listen")
                    || lower.contains("127.0.0.1")
                    || lower.contains("localhost")
                {
                    return Some(port);
                }
            }
        }
        if let Some(idx) = lower.find("port") {
            if let Some(rest) = line.get(idx.saturating_add(4)..) {
                let digits_start = rest.trim_start_matches([' ', ':', '=']);
                if let Some(port) = leading_u16(digits_start) {
                    return Some(port);
                }
            }
        }
    }
    None
}

fn leading_u16(text: &str) -> Option<u16> {
    let digit_len = text.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let digits = text.get(..digit_len)?;
    digits.parse::<u16>().ok().filter(|&port| port >= 1)
}

/// Validate a Unix domain socket path before binding or connecting.
#[cfg(unix)]
pub fn validate_unix_socket_path(path: &Path) -> Result<(), DapError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() {
        return Err(DapError::InvalidArgument(
            "Unix domain socket path must not be empty".to_owned(),
        ));
    }
    if raw.contains('\0') {
        return Err(DapError::InvalidArgument(
            "Unix domain socket path must not contain NUL bytes".to_owned(),
        ));
    }
    if path.as_os_str().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(DapError::InvalidArgument(format!(
            "Unix domain socket path length ({} bytes) exceeds safe sun_path limit ({MAX_UNIX_SOCKET_PATH_BYTES} bytes)",
            path.as_os_str().len()
        )));
    }
    Ok(())
}

/// Allocate a short unique temporary path for a spawned Unix-socket DAP adapter.
#[cfg(unix)]
pub(crate) fn allocate_temp_socket_path(adapter_name: &str) -> Result<PathBuf, DapError> {
    let prefix: String = adapter_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let label = if prefix.is_empty() {
        "dap".to_owned()
    } else {
        prefix
    };
    let pid = std::process::id();
    let seq = NEXT_TEMP_SOCKET_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("odap-{label}-{pid}-{seq}.sock");

    let candidate = std::env::temp_dir().join(&file_name);
    if candidate.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return Ok(candidate);
    }
    let fallback = PathBuf::from("/tmp").join(file_name);
    validate_unix_socket_path(&fallback)?;
    Ok(fallback)
}

/// Connect directly to an existing Unix domain socket DAP server.
#[cfg(unix)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "connect timeouts are far below u64::MAX milliseconds"
)]
pub(crate) async fn connect_unix_stream(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, DapError> {
    validate_unix_socket_path(path)?;
    tokio::time::timeout(timeout, UnixStream::connect(path))
        .await
        .map_err(|_elapsed| DapError::Timeout {
            command: format!("unix:connect({})", path.display()),
            timeout_ms: timeout.as_millis() as u64,
        })?
        .map_err(|error| {
            DapError::Io(format!(
                "failed connecting DAP Unix socket `{}`: {error}",
                path.display()
            ))
        })
}

/// Wait for a spawned Unix-socket DAP adapter to bind `path` and establish a connection.
#[cfg(unix)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "socket readiness timeouts are far below u64::MAX milliseconds"
)]
pub(crate) async fn wait_for_unix_adapter_and_connect(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, DapError> {
    validate_unix_socket_path(path)?;
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DapError::Timeout {
                command: format!("unix:connect({})", path.display()),
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        if let Ok(stream) = UnixStream::connect(path).await {
            return Ok(stream);
        }
        let sleep_for =
            SOCKET_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

/// Best-effort cleanup of a temporary Unix domain socket file created by `oms-tool-dap`.
#[cfg(unix)]
pub(crate) fn cleanup_owned_socket_path(path: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup of a temporary socket file that may already be removed"
    )]
    let _ = std::fs::remove_file(path);
}
