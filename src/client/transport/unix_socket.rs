//! Unix domain socket (`#[cfg(unix)]`) DAP transport helpers enforcing component-wise
//! non-symlink verification, `(dev, ino)` identity pinning, and private `0700` socket directory
//! allocation/cleanup.

use std::{
    collections::hash_map::RandomState,
    fs::{DirBuilder, File, Metadata, Permissions},
    hash::{BuildHasher, Hasher},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

use tokio::net::UnixStream;

use super::{SOCKET_POLL_INTERVAL, SupervisedAdapterProcess, wait_briefly_for_exit};
use crate::error::DapError;

/// Conservative maximum byte length for a Unix domain socket path (`sun_path` is 104 bytes on
/// macOS and 108 bytes on Linux).
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Maximum atomic `mkdir` attempts when allocating a private `0700` temporary Unix socket
/// directory (`CS-37`).
const MAX_PRIVATE_SOCKET_DIR_ATTEMPTS: usize = 16;

static NEXT_TEMP_SOCKET_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validate a Unix domain socket path before binding or connecting.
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
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(DapError::InvalidArgument(format!(
            "Unix domain socket path `{}` must not contain `..` traversal segments",
            path.display()
        )));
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
/// spawned adapter, pinning `(dev, ino)` and removing both socket and directory on disconnect or
/// [`Drop`] only if identity and ancestor non-symlink checks still hold.
pub(in crate::client) struct OwnedUnixSocket {
    dir: PathBuf,
    socket_path: PathBuf,
    dir_dev: u64,
    dir_ino: u64,
}

impl OwnedUnixSocket {
    #[cfg(test)]
    pub(in crate::client) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(in crate::client) fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub(in crate::client) fn verify_dir_identity(&self, action: &str) -> Result<(), DapError> {
        let _ = verify_no_symlink_components(&self.dir, action, false)?;
        let meta =
            std::fs::symlink_metadata(&self.dir).map_err(|error| DapError::CapabilityDenied {
                action: action.to_owned(),
                reason: format!(
                    "failed verifying private DAP Unix socket directory `{}`: {error}",
                    self.dir.display()
                ),
            })?;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || (meta.permissions().mode() & 0o077) != 0
            || meta.dev() != self.dir_dev
            || meta.ino() != self.dir_ino
        {
            return Err(DapError::CapabilityDenied {
                action: action.to_owned(),
                reason: format!(
                    "private DAP Unix socket directory `{}` changed identity or permissions; refusing operation",
                    self.dir.display()
                ),
            });
        }
        Ok(())
    }

    pub(in crate::client) fn cleanup(&self) {
        if self.verify_dir_identity("cleanup_dap_unix_socket").is_err() {
            return;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path) {
            if !meta.file_type().is_symlink() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of a verified temporary socket file"
                )]
                let _ = std::fs::remove_file(&self.socket_path);
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of a verified private temporary socket directory"
        )]
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Allocate an unpredictable `0700` private temporary directory and socket path inside it (never
/// placing sockets directly in world-writable `/tmp`), canonicalizing the base directory so no
/// ancestor component is a symlink.
pub(in crate::client) fn allocate_private_socket_dir() -> Result<OwnedUnixSocket, DapError> {
    let sample_suffix = Path::new("odap-0123456789ab").join("s.sock");
    let temp_base = std::env::temp_dir();
    let canonical_temp = std::fs::canonicalize(&temp_base).unwrap_or(temp_base);
    let base_dir =
        if canonical_temp.join(&sample_suffix).as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
            canonical_temp
        } else {
            let fallback = PathBuf::from("/tmp");
            std::fs::canonicalize(&fallback).unwrap_or(fallback)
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
                let owned = OwnedUnixSocket {
                    dir,
                    socket_path,
                    dir_dev: meta.dev(),
                    dir_ino: meta.ino(),
                };
                if let Err(error) = owned.verify_dir_identity("spawn_dap_unix_socket") {
                    owned.cleanup();
                    return Err(error);
                }
                return Ok(owned);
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

/// On macOS, `/var` and `/tmp` are OS-owned canonical symlinks to `/private/var` and
/// `/private/tmp`; every other symlink component anywhere in a UDS path is always rejected.
fn is_os_canonical_root_symlink(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(prefix.to_str(), Some("/var" | "/tmp"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = prefix;
        false
    }
}

/// Walk every component of `path` with `lstat` (`symlink_metadata`) so neither the leaf nor any
/// parent directory component can be a symlink, returning the immediate parent directory's
/// `(dev, ino)` identity when present.
///
/// When `allow_missing_tail` is `true` (pre-spawn check or while polling for a spawned adapter to
/// create its socket path), stops once a not-yet-created suffix component is reached after
/// verifying every existing ancestor component; once the socket exists, callers re-verify with
/// `allow_missing_tail = false` before and after `UnixStream::connect`.
fn verify_no_symlink_components(
    path: &Path,
    action: &str,
    allow_missing_tail: bool,
) -> Result<Option<(u64, u64)>, DapError> {
    let components: Vec<Component<'_>> = path.components().collect();
    let mut prefix = PathBuf::new();
    let mut parent_identity = None;
    let last_idx = components.len().saturating_sub(1);

    for (idx, component) in components.iter().enumerate() {
        match component {
            Component::ParentDir => {
                return Err(DapError::CapabilityDenied {
                    action: action.to_owned(),
                    reason: format!(
                        "refusing `..` traversal segment in DAP Unix socket path `{}`",
                        path.display()
                    ),
                });
            }
            Component::RootDir => {
                prefix.push(component.as_os_str());
                continue;
            }
            Component::CurDir => {
                if prefix.as_os_str().is_empty() {
                    prefix.push(".");
                }
                continue;
            }
            Component::Prefix(_) | Component::Normal(_) => {
                prefix.push(component.as_os_str());
            }
        }

        let is_leaf = idx == last_idx;
        let meta = match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => meta,
            Err(error) if allow_missing_tail && error.kind() == ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => {
                return Err(DapError::Io(format!(
                    "failed inspecting DAP Unix socket path component `{}`: {error}",
                    prefix.display()
                )));
            }
        };

        if meta.file_type().is_symlink() {
            if !is_leaf && is_os_canonical_root_symlink(&prefix) {
                continue;
            }
            return Err(DapError::CapabilityDenied {
                action: action.to_owned(),
                reason: format!(
                    "refusing to traverse symlink `{}` in DAP Unix socket path `{}`",
                    prefix.display(),
                    path.display()
                ),
            });
        }

        if !is_leaf {
            if !meta.is_dir() {
                return Err(DapError::CapabilityDenied {
                    action: action.to_owned(),
                    reason: format!(
                        "DAP Unix socket parent component `{}` is not a directory",
                        prefix.display()
                    ),
                });
            }
            parent_identity = Some((meta.dev(), meta.ino()));
        }
    }

    Ok(parent_identity)
}

/// Reject any symlink at `path` or in any parent directory component before spawning a Unix-socket
/// DAP adapter.
pub(in crate::client) fn reject_existing_unix_socket_symlink(path: &Path) -> Result<(), DapError> {
    let _ = verify_no_symlink_components(path, "spawn_dap_unix_socket", true)?;
    Ok(())
}

/// Verify via component-wise `lstat` (`symlink_metadata`) that neither any parent directory nor
/// `path` itself is a symlink and that `path` is a real Unix domain socket.
fn verify_real_unix_socket(path: &Path) -> Result<(Option<(u64, u64)>, Metadata), DapError> {
    let parent_id = verify_no_symlink_components(path, "connect_dap_unix_socket", false)?;
    let meta = std::fs::symlink_metadata(path).map_err(|error| {
        DapError::Io(format!(
            "failed inspecting DAP Unix socket `{}`: {error}",
            path.display()
        ))
    })?;
    verify_unix_socket_metadata(path, &meta)?;
    Ok((parent_id, meta))
}

fn verify_unix_socket_metadata(path: &Path, meta: &Metadata) -> Result<(), DapError> {
    if meta.file_type().is_symlink() {
        return Err(DapError::CapabilityDenied {
            action: "connect_dap_unix_socket".to_owned(),
            reason: format!(
                "refusing to follow symlink at DAP Unix socket path `{}`",
                path.display()
            ),
        });
    }
    if !meta.file_type().is_socket() {
        return Err(DapError::CapabilityDenied {
            action: "connect_dap_unix_socket".to_owned(),
            reason: format!(
                "DAP Unix socket path `{}` is not a Unix domain socket",
                path.display()
            ),
        });
    }
    Ok(())
}

fn verify_same_unix_socket(
    path: &Path,
    before_parent: Option<(u64, u64)>,
    before: &Metadata,
) -> Result<(), DapError> {
    let (after_parent, after) = verify_real_unix_socket(path)?;
    if before_parent != after_parent || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(DapError::CapabilityDenied {
            action: "connect_dap_unix_socket".to_owned(),
            reason: format!(
                "DAP Unix socket `{}` or its parent directory changed identity during connect; refusing connection",
                path.display()
            ),
        });
    }
    Ok(())
}

/// Connect directly to an existing Unix domain socket DAP server, refusing symlinks (leaf or
/// parent directory) and non-socket files fail-closed.
#[expect(
    clippy::cast_possible_truncation,
    reason = "connect timeouts are far below u64::MAX milliseconds"
)]
pub(in crate::client) async fn connect_unix_stream(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, DapError> {
    validate_unix_socket_path(path)?;
    let (before_parent, before) = verify_real_unix_socket(path)?;
    let stream = tokio::time::timeout(timeout, UnixStream::connect(path))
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
        })?;
    if let Err(error) = verify_same_unix_socket(path, before_parent, &before) {
        drop(stream);
        return Err(error);
    }
    Ok(stream)
}

/// Wait for a spawned Unix-socket DAP adapter to bind a real socket at `path` (refusing symlinks
/// in leaf or parent directories, and non-socket files) and establish a connection, failing fast
/// if the child exits first.
#[expect(
    clippy::cast_possible_truncation,
    reason = "socket readiness timeouts are far below u64::MAX milliseconds"
)]
pub(in crate::client) async fn wait_for_unix_adapter_and_connect(
    path: &Path,
    owned_socket: Option<&OwnedUnixSocket>,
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
        if let Some(owned) = owned_socket {
            owned.verify_dir_identity("connect_dap_unix_socket")?;
        }
        let _ = verify_no_symlink_components(path, "connect_dap_unix_socket", true)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let (before_parent, meta) = verify_real_unix_socket(path)?;
                let attempt_timeout = remaining.min(Duration::from_secs(2));
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(attempt_timeout, UnixStream::connect(path)).await
                {
                    if let Err(error) = verify_same_unix_socket(path, before_parent, &meta) {
                        drop(stream);
                        return Err(error);
                    }
                    if let Some(owned) = owned_socket {
                        if let Err(error) = owned.verify_dir_identity("connect_dap_unix_socket") {
                            drop(stream);
                            return Err(error);
                        }
                    }
                    if let Some(exit_desc) = process.try_wait_exited().await {
                        drop(stream);
                        return Err(DapError::TransportClosed(format!(
                            "Unix-socket DAP adapter {exit_desc}; refusing connection to `{}`",
                            path.display()
                        )));
                    }
                    return Ok(stream);
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                if let Some(exit_desc) = wait_briefly_for_exit(process).await {
                    return Err(DapError::TransportClosed(format!(
                        "Unix-socket DAP adapter {exit_desc} before accepting connections on `{}`",
                        path.display()
                    )));
                }
                return Err(DapError::Io(format!(
                    "failed inspecting DAP Unix socket `{}`: {error}",
                    path.display()
                )));
            }
        }
        let sleep_for =
            SOCKET_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}
