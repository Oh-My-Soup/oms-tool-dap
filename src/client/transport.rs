//! Localhost TCP (SSRF-safe by default) and Unix domain socket (`#[cfg(unix)]`) DAP transports
//! alongside stdio.

#[cfg(unix)]
use std::{
    collections::hash_map::RandomState,
    fs::{DirBuilder, File, Permissions},
    hash::{BuildHasher, Hasher},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[cfg(unix)]
use oms_confinement::ConfinementPolicy;
#[cfg(unix)]
use oms_platform_fs_safe::normalize_without_parent;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    sync::oneshot,
    task::AbortHandle,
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
const EXIT_REAP_POLL_ATTEMPTS: usize = 10;
const EXIT_REAP_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Sliding window cap while scanning adapter stdout for a TCP listening port banner.
const MAX_STDOUT_BANNER_BYTES: usize = 4096;

/// Conservative maximum byte length for a Unix domain socket path (`sun_path` is 104 bytes on
/// macOS and 108 bytes on Linux).
#[cfg(unix)]
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Maximum atomic `mkdir` attempts when allocating a private `0700` temporary Unix socket
/// directory (`CS-37`).
#[cfg(unix)]
const MAX_PRIVATE_SOCKET_DIR_ATTEMPTS: usize = 16;

#[cfg(unix)]
static NEXT_TEMP_SOCKET_SEQ: AtomicU64 = AtomicU64::new(1);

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
    let expected_text = expected_port.map(|port| port.to_string());
    let mut window = String::new();
    let mut chunk = [0u8; 1024];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                // On EOF, inspect any remaining non-newline-terminated banner text once.
                if port_tx.is_some() && !window.is_empty() {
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
                    let matched = match (expected_port, expected_text.as_deref(), complete_lines) {
                        (Some(port), Some(needle), Some(lines)) if lines.contains(needle) => {
                            Some(port)
                        }
                        (None, _, Some(lines)) => parse_announced_port(lines),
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

/// Owned private `0700` temporary directory holding a single Unix domain socket created for a
/// spawned adapter, removed together with its socket on disconnect or [`Drop`].
#[cfg(unix)]
pub(crate) struct OwnedUnixSocket {
    dir: PathBuf,
    socket_path: PathBuf,
}

#[cfg(unix)]
impl OwnedUnixSocket {
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub(crate) fn cleanup(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of a temporary socket file that may already be removed"
        )]
        let _ = std::fs::remove_file(&self.socket_path);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of a private temporary socket directory"
        )]
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Allocate an unpredictable `0700` private temporary directory and socket path inside it (never
/// placing sockets directly in world-writable `/tmp`).
#[cfg(unix)]
pub(crate) fn allocate_private_socket_dir() -> Result<OwnedUnixSocket, DapError> {
    let sample_suffix = Path::new("odap-0123456789ab").join("s.sock");
    let temp_base = std::env::temp_dir();
    let base_dir = if temp_base.join(&sample_suffix).as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES
    {
        temp_base
    } else {
        PathBuf::from("/tmp")
    };

    for _ in 0..MAX_PRIVATE_SOCKET_DIR_ATTEMPTS {
        let token = random_socket_dir_token() & 0x0000_ffff_ffff_ffff;
        let dir = base_dir.join(format!("odap-{token:012x}"));
        let socket_path = dir.join("s.sock");
        validate_unix_socket_path(&socket_path)?;

        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                if let Err(error) = std::fs::set_permissions(&dir, Permissions::from_mode(0o700)) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup after failing to tighten private socket directory permissions"
                    )]
                    let _ = std::fs::remove_dir(&dir);
                    return Err(DapError::Io(format!(
                        "failed setting 0700 permissions on private Unix socket directory `{}`: {error}",
                        dir.display()
                    )));
                }
                let meta = std::fs::symlink_metadata(&dir).map_err(|error| {
                    DapError::Io(format!(
                        "failed verifying private Unix socket directory `{}`: {error}",
                        dir.display()
                    ))
                })?;
                if meta.file_type().is_symlink()
                    || !meta.is_dir()
                    || (meta.permissions().mode() & 0o077) != 0
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup after refusing unexpected private socket directory metadata"
                    )]
                    let _ = std::fs::remove_dir(&dir);
                    return Err(DapError::Io(format!(
                        "private Unix socket directory `{}` failed 0700 ownership verification",
                        dir.display()
                    )));
                }
                return Ok(OwnedUnixSocket { dir, socket_path });
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(DapError::Io(format!(
                    "failed creating private 0700 Unix socket directory `{}`: {error}",
                    dir.display()
                )));
            }
        }
    }

    Err(DapError::Io(
        "exhausted retries allocating private 0700 Unix socket directory".to_owned(),
    ))
}

#[cfg(unix)]
fn random_socket_dir_token() -> u64 {
    let mut bytes = [0u8; 8];
    if let Ok(mut urandom) = File::open("/dev/urandom") {
        if urandom.read_exact(&mut bytes).is_ok() {
            return u64::from_le_bytes(bytes);
        }
    }
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(NEXT_TEMP_SOCKET_SEQ.fetch_add(1, Ordering::Relaxed));
    if let Ok(since_epoch) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        hasher.write_u128(since_epoch.as_nanos());
    }
    hasher.finish()
}

/// Verify that `dir` is an existing, non-symlink, owner-private (`0700`, zero group/other bits)
/// directory and is NOT a shared temp/root directory (`/`, `/tmp`, `/var/tmp`, `temp_dir()`).
#[cfg(unix)]
pub(crate) fn verify_private_socket_parent_dir(
    adapter_name: &str,
    dir: &Path,
) -> Result<PathBuf, DapError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|error| DapError::InvalidPolicy {
        adapter_id: adapter_name.to_owned(),
        reason: format!(
            "confined Unix socket parent directory `{}` is not accessible: {error}",
            dir.display()
        ),
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket parent `{}` must be a real directory (not a symlink)",
                dir.display()
            ),
        });
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket parent `{}` must be private (mode 0700, no group/other access)",
                dir.display()
            ),
        });
    }
    let canonical = std::fs::canonicalize(dir).map_err(|error| DapError::InvalidPolicy {
        adapter_id: adapter_name.to_owned(),
        reason: format!(
            "failed canonicalizing confined Unix socket parent `{}`: {error}",
            dir.display()
        ),
    })?;
    if is_shared_system_dir(&canonical) {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket parent `{}` must not be a shared temp or root directory",
                canonical.display()
            ),
        });
    }
    Ok(canonical)
}

#[cfg(unix)]
fn is_shared_system_dir(canonical: &Path) -> bool {
    if canonical == Path::new("/")
        || canonical == Path::new("/tmp")
        || canonical == Path::new("/var/tmp")
        || canonical == Path::new("/private/tmp")
        || canonical == Path::new("/private/var/tmp")
    {
        return true;
    }
    for shared in [Path::new("/tmp"), Path::new("/var/tmp")] {
        if let Ok(canon_shared) = std::fs::canonicalize(shared) {
            if canonical == canon_shared {
                return true;
            }
        }
    }
    if let Ok(canon_temp) = std::fs::canonicalize(std::env::temp_dir()) {
        if canonical == canon_temp {
            return true;
        }
    }
    false
}

/// Validate a caller-supplied Unix socket path for `spawn_unix_socket_confined`:
/// - Path passes `validate_unix_socket_path`, is absolute, and contains no `..`.
/// - Its parent directory is an existing, non-symlink, owner-private (`0700`) directory, never
///   `/tmp` or a shared temp/root directory.
/// - Its parent directory is ALREADY authorized by an explicit private `read_write_path` in
///   `policy` (never silently widening `policy.read_write_paths` to arbitrary directories).
#[cfg(unix)]
pub(super) fn validate_confined_explicit_socket_path(
    adapter_name: &str,
    socket_path: &Path,
    policy: &ConfinementPolicy,
) -> Result<(), DapError> {
    validate_unix_socket_path(socket_path)?;
    if !socket_path.is_absolute() {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket path `{}` must be absolute",
                socket_path.display()
            ),
        });
    }
    normalize_without_parent(socket_path).map_err(|error| DapError::InvalidPolicy {
        adapter_id: adapter_name.to_owned(),
        reason: format!(
            "confined Unix socket path `{}` rejected: {error}",
            socket_path.display()
        ),
    })?;
    let Some(parent) = socket_path.parent() else {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket path `{}` has no parent directory",
                socket_path.display()
            ),
        });
    };
    let canon_parent = verify_private_socket_parent_dir(adapter_name, parent)?;
    let authorized = policy.read_write_paths.iter().any(|allowed| {
        verify_private_socket_parent_dir(adapter_name, allowed)
            .is_ok_and(|canon_allowed| canon_parent.starts_with(&canon_allowed))
    });
    if !authorized {
        return Err(DapError::InvalidPolicy {
            adapter_id: adapter_name.to_owned(),
            reason: format!(
                "confined Unix socket parent `{}` is not explicitly authorized in policy.read_write_paths",
                canon_parent.display()
            ),
        });
    }
    Ok(())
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

/// Wait for a spawned Unix-socket DAP adapter to bind `path` and establish a connection, failing
/// fast if the child exits before accepting connections.
#[cfg(unix)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "socket readiness timeouts are far below u64::MAX milliseconds"
)]
pub(super) async fn wait_for_unix_adapter_and_connect(
    path: &Path,
    process: &SupervisedAdapterProcess,
    timeout: Duration,
) -> Result<UnixStream, DapError> {
    validate_unix_socket_path(path)?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(exit_desc) = process.try_wait_exited().await {
            return Err(DapError::TransportClosed(format!(
                "Unix-socket DAP adapter {exit_desc} before accepting connections on `{}`",
                path.display()
            )));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DapError::Timeout {
                command: format!("unix:connect({})", path.display()),
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        if let Ok(stream) = UnixStream::connect(path).await {
            if let Some(exit_desc) = process.try_wait_exited().await {
                drop(stream);
                return Err(DapError::TransportClosed(format!(
                    "Unix-socket DAP adapter {exit_desc}; refusing connection to `{}`",
                    path.display()
                )));
            }
            return Ok(stream);
        }
        let sleep_for =
            SOCKET_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}
