//! TCP and Unix domain socket (`#[cfg(unix)]`) [`DapClient`] constructors.

#[cfg(unix)]
use std::path::PathBuf;
use std::{path::Path, sync::Arc};

use oms_confinement::{ConfinementPolicy, spawn_clean_env, spawn_confined_with_stdio};
use tokio::sync::Mutex;

#[cfg(unix)]
use super::SOCKET_ADAPTER_STDIO;
#[cfg(unix)]
use super::transport::{
    OwnedUnixSocket, allocate_private_socket_dir, connect_unix_stream,
    validate_confined_explicit_socket_path, validate_unix_socket_path,
    wait_for_unix_adapter_and_connect,
};
use super::{
    ChildConnectEndpoint, DEFAULT_SOCKET_READY_TIMEOUT, DapClient, DapClientConfig,
    SupervisedAdapterProcess, TCP_ADAPTER_STDIO,
    transport::{
        connect_tcp_stream, substitute_transport_args, validate_dap_tcp_target,
        wait_for_tcp_adapter_and_connect,
    },
};
use crate::{error::DapError, policy::DapAdapterPrincipal};

/// RAII guard cleaning up a freshly allocated private `0700` Unix socket directory if setup fails
/// before ownership transfers to [`DapClient`].
#[cfg(unix)]
struct OwnedSocketGuard(Option<OwnedUnixSocket>);

#[cfg(unix)]
impl OwnedSocketGuard {
    fn take(mut self) -> Option<OwnedUnixSocket> {
        self.0.take()
    }
}

#[cfg(unix)]
impl Drop for OwnedSocketGuard {
    fn drop(&mut self) {
        if let Some(owned) = self.0.take() {
            owned.cleanup();
        }
    }
}

impl DapClient {
    /// Connect directly to an already-listening DAP TCP server (`127.0.0.1` only by default for
    /// SSRF protection).
    ///
    /// If `principal` is provided, verifies both active status and `network_connect` authority.
    pub async fn connect_tcp(
        adapter_name: impl Into<String>,
        host: &str,
        port: u16,
        allow_non_loopback: bool,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        Self::connect_tcp_internal(
            adapter_name,
            host,
            port,
            allow_non_loopback,
            principal,
            config,
            true,
        )
        .await
    }

    pub(crate) async fn connect_tcp_internal(
        adapter_name: impl Into<String>,
        host: &str,
        port: u16,
        allow_non_loopback: bool,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
        unconfined: bool,
    ) -> Result<Self, DapError> {
        if let Some(ref active) = principal {
            active.check_active()?;
            if !active.granted_caps.flags.network_connect {
                return Err(DapError::CapabilityDenied {
                    action: "connect_dap_tcp".to_owned(),
                    reason: "DAP TCP connection requires `network_connect` capability on principal"
                        .to_owned(),
                });
            }
        }
        let connect_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let stream = connect_tcp_stream(host, port, allow_non_loopback, connect_timeout).await?;
        let (reader, writer) = stream.into_split();
        let endpoint = ChildConnectEndpoint::Tcp {
            host: host.trim().to_owned(),
            port,
            allow_non_loopback,
        };
        Ok(Self::from_parts(
            adapter_name.into(),
            principal,
            config,
            Box::new(writer),
            reader,
            None,
            SupervisedAdapterProcess::ConnectedOnly { unconfined },
            Some(endpoint),
            None,
            Vec::new(),
        ))
    }

    /// Spawn a clean-env DAP adapter that listens on localhost TCP (`127.0.0.1` by default) and
    /// connect to it once ready.
    ///
    /// When `requested_port` is `None`, `${port}` in `args` is substituted with `0` so the kernel
    /// atomically allocates an ephemeral port without TOCTOU races, and the actual bound port is
    /// discovered from the adapter's stdout listening banner.
    #[expect(
        clippy::too_many_arguments,
        reason = "transport spawn mirrors spawn_clean_env plus explicit host/port/SSRF controls"
    )]
    pub async fn spawn_tcp_clean_env(
        adapter_name: impl Into<String>,
        cwd: &Path,
        program: impl AsRef<Path>,
        args: &[String],
        host: &str,
        requested_port: Option<u16>,
        allow_non_loopback: bool,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        if let Some(ref active) = principal {
            active.check_active()?;
        }
        let _validated =
            validate_dap_tcp_target(host, requested_port.unwrap_or(1), allow_non_loopback)?;

        let rendered_args =
            substitute_transport_args(args, Some(requested_port.unwrap_or(0)), None);
        let program_path = program.as_ref();
        let mut child = spawn_clean_env(
            program_path,
            &rendered_args,
            cwd.is_dir().then_some(cwd),
            &config.allowed_env,
            TCP_ADAPTER_STDIO,
        )
        .map_err(|error| {
            DapError::Io(format!(
                "failed spawning TCP DAP adapter `{}`: {error}",
                program_path.display()
            ))
        })?;
        let pid = child.id();
        let stdout = child.take_stdout();
        let tree_slot = Arc::new(Mutex::new(Some(child)));
        if let Some(authority) = &principal {
            if let Err(error) = authority
                .attach_unconfined_child(Arc::clone(&tree_slot))
                .await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup when principal was concurrently revoked"
                )]
                let _ = SupervisedAdapterProcess::CleanEnv(tree_slot).kill().await;
                return Err(error);
            }
        }
        let process = SupervisedAdapterProcess::CleanEnv(tree_slot);
        let ready_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let (stream, resolved_port, drain_handle) = match wait_for_tcp_adapter_and_connect(
            host,
            requested_port,
            allow_non_loopback,
            stdout,
            &process,
            ready_timeout,
        )
        .await
        {
            Ok(connected) => connected,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup so failed TCP spawn never orphans the adapter"
                )]
                let _ = process.kill().await;
                return Err(error);
            }
        };
        let (reader, writer) = stream.into_split();
        let endpoint = ChildConnectEndpoint::Tcp {
            host: host.trim().to_owned(),
            port: resolved_port,
            allow_non_loopback,
        };
        Ok(Self::from_parts(
            adapter_name.into(),
            principal,
            config,
            Box::new(writer),
            reader,
            pid,
            process,
            Some(endpoint),
            None,
            drain_handle.into_iter().collect(),
        ))
    }

    /// Spawn an OS-confined DAP adapter that listens on localhost TCP (`127.0.0.1` by default).
    /// Requires `network_connect` on `principal` (enforced fail-closed by
    /// [`DapAdapterPrincipal::validate_confinement_policy`]).
    ///
    /// When `requested_port` is `None`, `${port}` in `args` is substituted with `0` for atomic
    /// kernel port allocation and stdout banner discovery (zero TOCTOU port race).
    #[expect(
        clippy::too_many_arguments,
        reason = "confined TCP spawn mirrors spawn_confined plus explicit host/port/SSRF controls"
    )]
    pub async fn spawn_tcp_confined(
        adapter_name: impl Into<String>,
        principal: Arc<DapAdapterPrincipal>,
        mut policy: ConfinementPolicy,
        args: &[String],
        host: &str,
        requested_port: Option<u16>,
        allow_non_loopback: bool,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        principal.check_active()?;
        let _validated =
            validate_dap_tcp_target(host, requested_port.unwrap_or(1), allow_non_loopback)?;
        if policy.allowed_env.is_empty() {
            policy = policy.with_allowed_env(config.allowed_env.clone());
        }
        policy = policy.with_allow_network(true);
        principal.validate_confinement_policy(&policy)?;

        let rendered_args =
            substitute_transport_args(args, Some(requested_port.unwrap_or(0)), None);
        let mut child = spawn_confined_with_stdio(&policy, &rendered_args, TCP_ADAPTER_STDIO)?;
        let pid = child.id();
        let stdout = child.take_stdout();
        let child_slot = Arc::new(Mutex::new(Some(child)));
        if let Err(error) = principal.attach_child(Arc::clone(&child_slot)).await {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup when principal was concurrently revoked"
            )]
            let _ = SupervisedAdapterProcess::Confined(child_slot).kill().await;
            return Err(error);
        }
        let process = SupervisedAdapterProcess::Confined(child_slot);
        let ready_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let (stream, resolved_port, drain_handle) = match wait_for_tcp_adapter_and_connect(
            host,
            requested_port,
            allow_non_loopback,
            stdout,
            &process,
            ready_timeout,
        )
        .await
        {
            Ok(connected) => connected,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup so failed confined TCP spawn never orphans the adapter"
                )]
                let _ = process.kill().await;
                return Err(error);
            }
        };
        let (reader, writer) = stream.into_split();
        let endpoint = ChildConnectEndpoint::Tcp {
            host: host.trim().to_owned(),
            port: resolved_port,
            allow_non_loopback,
        };
        Ok(Self::from_parts(
            adapter_name.into(),
            Some(principal),
            config,
            Box::new(writer),
            reader,
            pid,
            process,
            Some(endpoint),
            None,
            drain_handle.into_iter().collect(),
        ))
    }

    /// Connect directly to an already-listening Unix domain socket DAP server.
    ///
    /// If `principal` is provided, verifies both active status and `network_connect` authority.
    #[cfg(unix)]
    pub async fn connect_unix_socket(
        adapter_name: impl Into<String>,
        socket_path: impl AsRef<Path>,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        Self::connect_unix_socket_internal(adapter_name, socket_path, principal, config, true).await
    }

    #[cfg(unix)]
    pub(crate) async fn connect_unix_socket_internal(
        adapter_name: impl Into<String>,
        socket_path: impl AsRef<Path>,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
        unconfined: bool,
    ) -> Result<Self, DapError> {
        if let Some(ref active) = principal {
            active.check_active()?;
            if !active.granted_caps.flags.network_connect {
                return Err(DapError::CapabilityDenied {
                    action: "connect_dap_unix_socket".to_owned(),
                    reason:
                        "DAP Unix socket connection requires `network_connect` capability on principal"
                            .to_owned(),
                });
            }
        }
        let path = socket_path.as_ref();
        let connect_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let stream = connect_unix_stream(path, connect_timeout).await?;
        let (reader, writer) = stream.into_split();
        Ok(Self::from_parts(
            adapter_name.into(),
            principal,
            config,
            Box::new(writer),
            reader,
            None,
            SupervisedAdapterProcess::ConnectedOnly { unconfined },
            Some(ChildConnectEndpoint::UnixSocket(path.to_path_buf())),
            None,
            Vec::new(),
        ))
    }

    /// Spawn a clean-env Unix-socket DAP adapter (e.g. `dlv dap --listen=unix:<path>`) and connect
    /// to it once ready. Substitutes `${socket}` in `args` if present, otherwise appends
    /// `--listen=unix:<path>`.
    ///
    /// When `requested_socket_path` is `None`, allocates an unpredictable `0700` private temporary
    /// directory and removes both socket and directory on disconnect or [`Drop`].
    #[cfg(unix)]
    pub async fn spawn_unix_socket_clean_env(
        adapter_name: impl Into<String>,
        cwd: &Path,
        program: impl AsRef<Path>,
        args: &[String],
        requested_socket_path: Option<PathBuf>,
        principal: Option<Arc<DapAdapterPrincipal>>,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        if let Some(ref active) = principal {
            active.check_active()?;
        }
        let adapter_name = adapter_name.into();
        let (socket_path, owned_guard) = if let Some(path) = requested_socket_path {
            validate_unix_socket_path(&path)?;
            (path, OwnedSocketGuard(None))
        } else {
            let owned = allocate_private_socket_dir()?;
            let path = owned.socket_path().to_path_buf();
            (path, OwnedSocketGuard(Some(owned)))
        };

        let mut rendered_args = substitute_transport_args(args, None, Some(&socket_path));
        if !args.iter().any(|arg| arg.contains("${socket}")) {
            rendered_args.push(format!("--listen=unix:{}", socket_path.display()));
        }

        let program_path = program.as_ref();
        let child = spawn_clean_env(
            program_path,
            &rendered_args,
            cwd.is_dir().then_some(cwd),
            &config.allowed_env,
            SOCKET_ADAPTER_STDIO,
        )
        .map_err(|error| {
            DapError::Io(format!(
                "failed spawning Unix-socket DAP adapter `{}`: {error}",
                program_path.display()
            ))
        })?;
        let pid = child.id();
        let tree_slot = Arc::new(Mutex::new(Some(child)));
        if let Some(authority) = &principal {
            if let Err(error) = authority
                .attach_unconfined_child(Arc::clone(&tree_slot))
                .await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup when principal was concurrently revoked"
                )]
                let _ = SupervisedAdapterProcess::CleanEnv(tree_slot).kill().await;
                return Err(error);
            }
        }
        let process = SupervisedAdapterProcess::CleanEnv(tree_slot);
        let ready_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let stream =
            match wait_for_unix_adapter_and_connect(&socket_path, &process, ready_timeout).await {
                Ok(connected) => connected,
                Err(error) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup so failed UDS spawn never orphans the adapter"
                    )]
                    let _ = process.kill().await;
                    return Err(error);
                }
            };
        let (reader, writer) = stream.into_split();
        Ok(Self::from_parts(
            adapter_name,
            principal,
            config,
            Box::new(writer),
            reader,
            pid,
            process,
            Some(ChildConnectEndpoint::UnixSocket(socket_path)),
            owned_guard.take(),
            Vec::new(),
        ))
    }

    /// Spawn an OS-confined Unix-socket DAP adapter. Enforces `principal.validate_confinement_policy`
    /// fail-closed (requiring writable private `0700` socket directory + network authority on the
    /// principal).
    ///
    /// When `requested_socket_path` is `None`, allocates an unpredictable `0700` private directory
    /// and grants read-write access ONLY to that single private directory (never `/tmp`). When
    /// `requested_socket_path` is `Some`, fails closed unless its parent is a verified `0700`
    /// private directory already explicitly authorized in `policy.read_write_paths`.
    #[cfg(unix)]
    pub async fn spawn_unix_socket_confined(
        adapter_name: impl Into<String>,
        principal: Arc<DapAdapterPrincipal>,
        mut policy: ConfinementPolicy,
        args: &[String],
        requested_socket_path: Option<PathBuf>,
        config: DapClientConfig,
    ) -> Result<Self, DapError> {
        principal.check_active()?;
        let adapter_name = adapter_name.into();
        let (socket_path, owned_guard) = if let Some(path) = requested_socket_path {
            validate_confined_explicit_socket_path(&adapter_name, &path, &policy)?;
            (path, OwnedSocketGuard(None))
        } else {
            let owned = allocate_private_socket_dir()?;
            let path = owned.socket_path().to_path_buf();
            policy = policy.with_read_write_path(owned.dir());
            (path, OwnedSocketGuard(Some(owned)))
        };
        if policy.allowed_env.is_empty() {
            policy = policy.with_allowed_env(config.allowed_env.clone());
        }
        policy = policy.with_allow_network(true);
        principal.validate_confinement_policy(&policy)?;

        let mut rendered_args = substitute_transport_args(args, None, Some(&socket_path));
        if !args.iter().any(|arg| arg.contains("${socket}")) {
            rendered_args.push(format!("--listen=unix:{}", socket_path.display()));
        }

        let child = spawn_confined_with_stdio(&policy, &rendered_args, SOCKET_ADAPTER_STDIO)?;
        let pid = child.id();
        let child_slot = Arc::new(Mutex::new(Some(child)));
        if let Err(error) = principal.attach_child(Arc::clone(&child_slot)).await {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup when principal was concurrently revoked"
            )]
            let _ = SupervisedAdapterProcess::Confined(child_slot).kill().await;
            return Err(error);
        }
        let process = SupervisedAdapterProcess::Confined(child_slot);
        let ready_timeout = config.request_timeout.min(DEFAULT_SOCKET_READY_TIMEOUT);
        let stream = match wait_for_unix_adapter_and_connect(&socket_path, &process, ready_timeout)
            .await
        {
            Ok(connected) => connected,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup so failed confined UDS spawn never orphans the adapter"
                )]
                let _ = process.kill().await;
                return Err(error);
            }
        };
        let (reader, writer) = stream.into_split();
        Ok(Self::from_parts(
            adapter_name,
            Some(principal),
            config,
            Box::new(writer),
            reader,
            pid,
            process,
            Some(ChildConnectEndpoint::UnixSocket(socket_path)),
            owned_guard.take(),
            Vec::new(),
        ))
    }
}
