//! Transport-aware adapter spawning and attach host validation for [`DapSessionManager`].

use std::{path::Path, sync::Arc};

use oms_confinement::ConfinementPolicy;

use super::{AdapterRuntime, DapExecutionMode, DapSessionManager};
#[cfg(unix)]
use crate::client::verify_private_socket_parent_dir;
use crate::{
    client::{DapClient, DapClientConfig},
    error::DapError,
    policy::DapAdapterPrincipal,
    types::DapTransport,
};

impl DapSessionManager {
    #[expect(
        clippy::too_many_arguments,
        reason = "transport-aware adapter spawner combining binary, transport, confinement principal, and runtime"
    )]
    pub(super) async fn spawn_adapter_client(
        &self,
        adapter_name: &str,
        cwd: &Path,
        adapter_program: &Path,
        adapter_args: &[String],
        transport: &DapTransport,
        principal: Option<Arc<DapAdapterPrincipal>>,
        runtime: Option<AdapterRuntime>,
    ) -> Result<Arc<DapClient>, DapError> {
        let mut client_config = self.state.client_config.clone();
        let mut execution_mode = self.state.execution_mode;
        if let Some(runtime) = runtime {
            execution_mode = runtime.execution_mode;
            if let Some(env) = runtime.env {
                client_config.allowed_env = env;
            }
        }

        let client = match transport {
            DapTransport::Stdio => match execution_mode {
                DapExecutionMode::CleanEnvProcess => {
                    DapClient::spawn_clean_env(
                        adapter_name,
                        cwd,
                        adapter_program,
                        adapter_args,
                        principal,
                        client_config,
                    )
                    .await?
                }
                DapExecutionMode::OsConfined => {
                    let principal = require_confined_principal(principal)?;
                    let policy = self.build_confinement_policy(
                        adapter_program,
                        cwd,
                        &principal,
                        &client_config,
                    );
                    DapClient::spawn_confined(
                        adapter_name,
                        principal,
                        policy,
                        adapter_args,
                        client_config,
                    )
                    .await?
                }
            },

            DapTransport::Tcp {
                host,
                port,
                connect_only: true,
                allow_non_loopback,
            } => {
                if execution_mode == DapExecutionMode::OsConfined {
                    return Err(DapError::CapabilityDenied {
                        action: "connect_dap_tcp".to_owned(),
                        reason: "connect_only TCP DAP transport connects to an external unsandboxed server and cannot run under OsConfined mode; configure CleanEnvProcess explicitly".to_owned(),
                    });
                }
                let target_port = port.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "TCP `connect_only` transport requires an explicit `port`".to_owned(),
                    )
                })?;
                DapClient::connect_tcp(
                    adapter_name,
                    host,
                    target_port,
                    *allow_non_loopback,
                    principal,
                    client_config,
                )
                .await?
            }

            DapTransport::Tcp {
                host,
                port,
                connect_only: false,
                allow_non_loopback,
            } => match execution_mode {
                DapExecutionMode::CleanEnvProcess => {
                    DapClient::spawn_tcp_clean_env(
                        adapter_name,
                        cwd,
                        adapter_program,
                        adapter_args,
                        host,
                        *port,
                        *allow_non_loopback,
                        principal,
                        client_config,
                    )
                    .await?
                }
                DapExecutionMode::OsConfined => {
                    let principal = require_confined_principal(principal)?;
                    let policy = self.build_confinement_policy(
                        adapter_program,
                        cwd,
                        &principal,
                        &client_config,
                    );
                    DapClient::spawn_tcp_confined(
                        adapter_name,
                        principal,
                        policy,
                        adapter_args,
                        host,
                        *port,
                        *allow_non_loopback,
                        client_config,
                    )
                    .await?
                }
            },

            #[cfg(unix)]
            DapTransport::UnixSocket {
                path,
                connect_only: true,
            } => {
                if execution_mode == DapExecutionMode::OsConfined {
                    return Err(DapError::CapabilityDenied {
                        action: "connect_dap_unix_socket".to_owned(),
                        reason: "connect_only Unix socket DAP transport connects to an external unsandboxed server and cannot run under OsConfined mode; configure CleanEnvProcess explicitly".to_owned(),
                    });
                }
                let socket_path = path.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "Unix socket `connect_only` transport requires a `path`".to_owned(),
                    )
                })?;
                DapClient::connect_unix_socket(adapter_name, socket_path, principal, client_config)
                    .await?
            }

            #[cfg(unix)]
            DapTransport::UnixSocket {
                path,
                connect_only: false,
            } => match execution_mode {
                DapExecutionMode::CleanEnvProcess => {
                    DapClient::spawn_unix_socket_clean_env(
                        adapter_name,
                        cwd,
                        adapter_program,
                        adapter_args,
                        path.clone(),
                        principal,
                        client_config,
                    )
                    .await?
                }
                DapExecutionMode::OsConfined => {
                    let principal = require_confined_principal(principal)?;
                    let mut policy = self.build_confinement_policy(
                        adapter_program,
                        cwd,
                        &principal,
                        &client_config,
                    );
                    let resolved_socket_path = if let Some(explicit_path) = path.as_deref() {
                        let raw =
                            explicit_path
                                .to_str()
                                .ok_or_else(|| DapError::InvalidPolicy {
                                    adapter_id: adapter_name.to_owned(),
                                    reason: "confined Unix socket path must be valid UTF-8"
                                        .to_owned(),
                                })?;
                        let contained = self.state.workspace.resolve_contained_path(raw)?;
                        let Some(parent) = contained.parent() else {
                            return Err(DapError::InvalidPolicy {
                                adapter_id: adapter_name.to_owned(),
                                reason: format!(
                                    "confined Unix socket path `{}` has no parent directory",
                                    contained.display()
                                ),
                            });
                        };
                        let canon_parent = verify_private_socket_parent_dir(adapter_name, parent)?;
                        policy = policy.with_read_write_path(canon_parent);
                        Some(contained)
                    } else {
                        None
                    };
                    DapClient::spawn_unix_socket_confined(
                        adapter_name,
                        principal,
                        policy,
                        adapter_args,
                        resolved_socket_path,
                        client_config,
                    )
                    .await?
                }
            },

            #[cfg(not(unix))]
            DapTransport::UnixSocket { .. } => {
                return Err(DapError::InvalidArgument(
                    "Unix domain socket DAP transport is only supported on Unix platforms"
                        .to_owned(),
                ));
            }
        };
        Ok(Arc::new(client))
    }

    fn build_confinement_policy(
        &self,
        adapter_program: &Path,
        cwd: &Path,
        principal: &DapAdapterPrincipal,
        client_config: &DapClientConfig,
    ) -> ConfinementPolicy {
        let mut policy = ConfinementPolicy::new(adapter_program, principal.auth_domain.as_str())
            .with_allow_network(principal.granted_caps.flags.network_connect)
            .with_allow_subprocess(false)
            .with_allowed_env(client_config.allowed_env.clone());
        if self.state.workspace.as_path().is_dir() {
            policy = policy
                .with_read_only_path(self.state.workspace.as_path())
                .with_working_dir(cwd);
        }
        policy
    }
}

fn require_confined_principal(
    principal: Option<Arc<DapAdapterPrincipal>>,
) -> Result<Arc<DapAdapterPrincipal>, DapError> {
    principal.ok_or_else(|| DapError::CapabilityDenied {
        action: "spawn_dap_adapter".to_owned(),
        reason: "OsConfined DAP mode requires an attenuated DapAdapterPrincipal".to_owned(),
    })
}

pub(super) fn validate_attach_host(raw: &str) -> Result<(), DapError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(DapError::InvalidArgument(
            "attach `host` must be 1..=255 characters".to_owned(),
        ));
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(DapError::InvalidArgument(
            "attach `host` must not contain whitespace or control characters".to_owned(),
        ));
    }
    if raw.starts_with('-') {
        return Err(DapError::InvalidArgument(
            "attach `host` must not start with `-`".to_owned(),
        ));
    }
    if !raw
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(DapError::InvalidArgument(format!(
            "attach `host` `{raw}` contains forbidden characters"
        )));
    }
    Ok(())
}
