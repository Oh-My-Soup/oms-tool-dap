//! Unit tests for [`DapTool`] capability authorization, principal isolation, and adapter handle
//! enforcement.

use std::path::PathBuf;

use oms_contracts::{BranchId, LogicalCallId, TurnId};
use oms_kernel::{AuthorityLayers, CapFlags};
use oms_sdk::{CancelSignal, DenyAllHostCapProxy, ProgressReporter};
use serde_json::json;

use super::*;
use crate::policy::classify_debug_action;

fn test_ctx() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unit test")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn test_invocation(
    session_id: SessionId,
    arguments_json: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(1),
        tool_id: DAP_TOOL_ID.to_owned(),
        arguments_json,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn cap_set(
    scope: ResourceScope,
    fs_write: bool,
    network_connect: bool,
    delegate: bool,
) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.process_spawn = true;
    flags.fs_write = fs_write;
    flags.network_connect = network_connect;
    flags.delegate = delegate;
    CapabilitySet {
        flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    }
}

fn layers_with(effective_set: CapabilitySet) -> AuthorityLayers {
    AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: effective_set,
        parent: CapabilitySet::unbounded(),
        invocation: effective_set,
    }
}

fn dummy_adapter(name: &str, mode: DapExecutionMode) -> DebugAdapter {
    DebugAdapter {
        name: name.to_owned(),
        program: PathBuf::from("/nonexistent/mock-dap-adapter"),
        args: Vec::new(),
        languages: Vec::new(),
        execution_mode: mode,
        env: None,
    }
}

#[tokio::test]
async fn denied_unconfined_launch_and_attach_do_not_mutate_session_principals() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scope = ResourceScope::Single(7);
    let session = SessionId::new(101);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let sandbox_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: false,
    };
    let capped_write = CapabilitySpec::FsWrite {
        root_handle: static_handle(HOST_FILESYSTEM_HANDLE),
        subpath: None,
        max_write_bytes: Some(1024),
    };
    let subpath_write = CapabilitySpec::FsWrite {
        root_handle: static_handle(HOST_FILESYSTEM_HANDLE),
        subpath: Some(RelativeResourcePath::parse("tmp").expect("relative path")),
        max_write_bytes: None,
    };
    let full_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: true,
    };
    let debug_control_net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DEBUG_CONTROL_HANDLE)],
        allow_network: true,
    };
    let unrelated_net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle("unrelated-tool")],
        allow_network: true,
    };
    let unrestricted_write = CapabilitySpec::FsWrite {
        root_handle: static_handle(HOST_FILESYSTEM_HANDLE),
        subpath: None,
        max_write_bytes: None,
    };
    let full_grants = vec![
        full_spawn.clone(),
        unrestricted_write.clone(),
        ws_read.clone(),
    ];

    let tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(dummy_adapter("free", DapExecutionMode::CleanEnvProcess)),
    );

    let launch = json!({ "action": "launch", "adapter": "free", "program": "app" });
    let attach = json!({ "action": "attach", "adapter": "free", "pid": 1234 });
    let unknown_adapter = json!({ "action": "launch", "adapter": "missing", "program": "app" });

    // 1. Denied by empty grants, insufficient full-access grants, or non-adapter handles.
    for args in [&launch, &attach] {
        for grants in [
            Vec::new(),
            vec![sandbox_spawn.clone(), ws_read.clone()],
            vec![full_spawn.clone(), capped_write.clone(), ws_read.clone()],
            vec![full_spawn.clone(), subpath_write.clone(), ws_read.clone()],
            vec![
                debug_control_net_spawn.clone(),
                unrestricted_write.clone(),
                ws_read.clone(),
            ],
            vec![
                sandbox_spawn.clone(),
                debug_control_net_spawn.clone(),
                unrestricted_write.clone(),
                ws_read.clone(),
            ],
            vec![
                unrelated_net_spawn.clone(),
                unrestricted_write.clone(),
                ws_read.clone(),
            ],
            vec![
                sandbox_spawn.clone(),
                unrelated_net_spawn.clone(),
                unrestricted_write.clone(),
                ws_read.clone(),
            ],
        ] {
            let err = tool
                .execute(test_invocation(session, args.clone(), grants), test_ctx())
                .await
                .expect_err("unconfined call must be denied");
            assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
            assert!(
                tool.authority.lock().await.principals.is_empty(),
                "denied unconfined call must not mutate session principals"
            );
        }
    }

    // 2. Denied by adapter_to_start (unknown adapter).
    let err = tool
        .execute(
            test_invocation(session, unknown_adapter, Vec::new()),
            test_ctx(),
        )
        .await
        .expect_err("unknown adapter must fail");
    assert!(matches!(err, SdkError::InvalidArgument(_)), "{err:?}");
    assert!(tool.authority.lock().await.principals.is_empty());

    // 3. Denied by authority_layers lacking fs_write or network_connect.
    for (fs_write, network_connect) in [(false, true), (true, false)] {
        let layered_tool = DapTool::new(
            DapToolConfig::new(tmp.path())
                .with_adapter(dummy_adapter("free", DapExecutionMode::CleanEnvProcess))
                .with_authority_layers(
                    layers_with(cap_set(scope, fs_write, network_connect, false)),
                    scope,
                ),
        );
        let err = layered_tool
            .execute(
                test_invocation(session, launch.clone(), full_grants.clone()),
                test_ctx(),
            )
            .await
            .expect_err("authority_layers must deny unconfined launch");
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
        assert!(layered_tool.authority.lock().await.principals.is_empty());
    }

    // 4. Denied by parent_capabilities lacking fs_write or network_connect.
    for (fs_write, network_connect) in [(false, true), (true, false)] {
        let parent_tool = DapTool::new(
            DapToolConfig::new(tmp.path())
                .with_adapter(dummy_adapter("free", DapExecutionMode::CleanEnvProcess))
                .with_parent_capabilities(cap_set(scope, fs_write, network_connect, true), scope),
        );
        let err = parent_tool
            .execute(
                test_invocation(session, launch.clone(), full_grants.clone()),
                test_ctx(),
            )
            .await
            .expect_err("parent_capabilities must deny unconfined launch");
        assert!(
            matches!(
                &err,
                SdkError::CapabilityDenied(reason)
                    if reason.contains("exceed parent session authority")
            ),
            "expected authority amplification denial from parent_capabilities, got {err:?}"
        );
        assert!(parent_tool.authority.lock().await.principals.is_empty());
    }
}

#[tokio::test]
async fn confined_and_unconfined_principals_stay_isolated_within_same_session() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scope = ResourceScope::Single(9);
    let session = SessionId::new(202);
    let launch_cls = classify_debug_action(DebugAction::Launch, None);

    // Confined-only parent capabilities admit confined principal, then reject unconfined
    // principal for the SAME OMS session without reusing the cached confined principal.
    let confined_only_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_parent_capabilities(cap_set(scope, false, false, true), scope),
    );
    let confined = confined_only_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::OsConfined,
            &DapTransport::Stdio,
        )
        .await
        .expect("confined principal must succeed");
    assert!(!confined.granted_caps.flags.fs_write);
    assert!(!confined.granted_caps.flags.network_connect);

    let err = confined_only_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::CleanEnvProcess,
            &DapTransport::Stdio,
        )
        .await
        .expect_err("unconfined principal must not reuse cached confined principal");
    assert!(
        matches!(err, DapError::AuthorityAmplification { .. }),
        "{err:?}"
    );
    let tcp_err = confined_only_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::OsConfined,
            &DapTransport::tcp_spawn_loopback(),
        )
        .await
        .expect_err("confined TCP principal must require network_connect on parent_capabilities");
    assert!(
        matches!(tcp_err, DapError::AuthorityAmplification { .. }),
        "{tcp_err:?}"
    );
    {
        let authority = confined_only_tool.authority.lock().await;
        let entry = authority
            .principals
            .get(&session)
            .expect("confined stdio principal cached");
        assert!(entry.confined_stdio.is_some());
        assert!(entry.confined_tcp.is_none());
        assert!(entry.unconfined.is_none());
    }

    // Full parent capabilities grant each profile exact least-privilege flags and distinct
    // authorization domains within the SAME session.
    let full_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_parent_capabilities(cap_set(scope, true, true, true), scope),
    );
    let unconfined = full_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::CleanEnvProcess,
            &DapTransport::Stdio,
        )
        .await
        .expect("unconfined principal must succeed");
    assert!(unconfined.granted_caps.flags.fs_write);
    assert!(unconfined.granted_caps.flags.network_connect);

    let confined_after = full_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::OsConfined,
            &DapTransport::Stdio,
        )
        .await
        .expect("confined stdio principal after unconfined must succeed");
    assert!(!confined_after.granted_caps.flags.fs_write);
    assert!(!confined_after.granted_caps.flags.network_connect);
    assert_ne!(unconfined.auth_domain, confined_after.auth_domain);

    let confined_tcp = full_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::OsConfined,
            &DapTransport::tcp_spawn_loopback(),
        )
        .await
        .expect("confined TCP principal must succeed");
    assert!(confined_tcp.granted_caps.flags.network_connect);
    assert!(!confined_tcp.granted_caps.flags.fs_write);
    assert_ne!(confined_tcp.auth_domain, confined_after.auth_domain);
    assert_ne!(confined_tcp.auth_domain, unconfined.auth_domain);

    let confined_uds_err = full_tool
        .adapter_principal_for_session(
            session,
            &launch_cls,
            DapExecutionMode::OsConfined,
            &DapTransport::unix_socket_spawn(None),
        )
        .await
        .expect_err("confined UDS principal must fail closed");
    assert!(
        matches!(
            &confined_uds_err,
            DapError::CapabilityDenied { reason, .. }
                if reason.contains("Unix domain socket DAP transport cannot run under OsConfined mode")
        ),
        "{confined_uds_err:?}"
    );
}

#[test]
fn unrelated_network_process_spawn_spec_does_not_grant_debug_network_flag() {
    let scope = ResourceScope::Single(11);
    let watch_cls = classify_debug_action(
        DebugAction::Evaluate,
        Some(crate::types::DapEvaluateContext::Watch),
    );
    let grants = [
        CapabilitySpec::FsRead {
            root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
            subpath: None,
            constraints: FsConstraints::default(),
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![static_handle("unrelated-program")],
            allow_network: true,
        },
    ];
    let admitted = authorize_debug_action_from_specs(&watch_cls, &grants, scope)
        .expect("watch classification only needs FsRead");
    assert!(!admitted.flags.process_spawn);
    assert!(!admitted.flags.network_connect);
}

#[test]
fn launch_and_attach_require_dap_adapter_handle_not_debug_control() {
    let scope = ResourceScope::Single(13);
    let ws_read = CapabilitySpec::FsRead {
        root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let host_write = CapabilitySpec::FsWrite {
        root_handle: static_handle(HOST_FILESYSTEM_HANDLE),
        subpath: None,
        max_write_bytes: None,
    };
    let spawn = |handles: &[&str], allow_network: bool| CapabilitySpec::ProcessSpawn {
        allowed_program_handles: handles.iter().map(|id| static_handle(id)).collect(),
        allow_network,
    };

    // 1. `authorize_debug_action_from_specs` requires `dap-adapter` for launch/attach and
    //    rejects `debug-control`, unrelated, or empty handles.
    for action in [DebugAction::Launch, DebugAction::Attach] {
        let cls = classify_debug_action(action, None);
        for handles in [&[DEBUG_CONTROL_HANDLE][..], &["unrelated-program"][..], &[]] {
            for allow_network in [false, true] {
                let grants = [spawn(handles, allow_network), ws_read.clone()];
                let err = authorize_debug_action_from_specs(&cls, &grants, scope)
                    .expect_err("launch/attach must reject non-adapter program handle");
                assert!(
                    matches!(
                        &err,
                        DapError::CapabilityDenied { reason, .. }
                            if reason.contains(DAP_ADAPTER_PROGRAM_HANDLE)
                                && !reason.contains(DEBUG_CONTROL_HANDLE)
                    ),
                    "expected dap-adapter handle error for {action:?} with {handles:?}, got {err:?}"
                );
            }
        }

        let adapter_only = [spawn(&[DAP_ADAPTER_PROGRAM_HANDLE], false), ws_read.clone()];
        authorize_debug_action_from_specs(&cls, &adapter_only, scope)
            .expect("launch/attach admits dap-adapter handle");
        let both_handles = [
            spawn(&[DAP_ADAPTER_PROGRAM_HANDLE, DEBUG_CONTROL_HANDLE], false),
            ws_read.clone(),
        ];
        authorize_debug_action_from_specs(&cls, &both_handles, scope)
            .expect("launch/attach admits combined descriptor handles");
    }

    // 2. Non-spawning debug-control actions still admit `debug-control` and reject unrelated.
    for action in [
        DebugAction::Continue,
        DebugAction::SetBreakpoint,
        DebugAction::Evaluate,
    ] {
        let cls = classify_debug_action(action, None);
        let control_only = [spawn(&[DEBUG_CONTROL_HANDLE], false), ws_read.clone()];
        authorize_debug_action_from_specs(&cls, &control_only, scope)
            .expect("non-spawning exec action admits debug-control handle");
        let unrelated = [spawn(&["unrelated-program"], false), ws_read.clone()];
        let err = authorize_debug_action_from_specs(&cls, &unrelated, scope)
            .expect_err("non-spawning exec action must reject unrelated handle");
        assert!(matches!(err, DapError::CapabilityDenied { .. }), "{err:?}");
    }

    // 3. `check_full_access_granted` fails closed on empty grants and requires `dap-adapter`
    //    on the network-enabled `ProcessSpawn` spec for launch/attach.
    for action in [
        DebugAction::Launch,
        DebugAction::Attach,
        DebugAction::Evaluate,
        DebugAction::Continue,
        DebugAction::SetBreakpoint,
    ] {
        let err =
            check_full_access_granted(action, &[]).expect_err("empty grant list must fail closed");
        assert!(matches!(err, DapError::CapabilityDenied { .. }), "{err:?}");
    }

    for action in [DebugAction::Launch, DebugAction::Attach] {
        for grants in [
            vec![spawn(&[DEBUG_CONTROL_HANDLE], true), host_write.clone()],
            vec![spawn(&["unrelated-program"], true), host_write.clone()],
            vec![spawn(&[], true), host_write.clone()],
            vec![
                spawn(&[DAP_ADAPTER_PROGRAM_HANDLE], false),
                spawn(&[DEBUG_CONTROL_HANDLE], true),
                host_write.clone(),
            ],
        ] {
            let err = check_full_access_granted(action, &grants)
                .expect_err("launch/attach full-access check must require dap-adapter");
            assert!(matches!(err, DapError::CapabilityDenied { .. }), "{err:?}");
        }

        check_full_access_granted(
            action,
            &[
                spawn(&[DAP_ADAPTER_PROGRAM_HANDLE], true),
                host_write.clone(),
            ],
        )
        .expect("launch/attach full-access check admits dap-adapter with network + host write");
    }

    for action in [DebugAction::Evaluate, DebugAction::Continue] {
        check_full_access_granted(
            action,
            &[spawn(&[DEBUG_CONTROL_HANDLE], true), host_write.clone()],
        )
        .expect("running-session action admits debug-control with network + host write");
    }
}

#[tokio::test]
async fn escaping_program_path_fails_before_discovery_or_principal_mutation() {
    let outer = tempfile::tempdir().expect("outer tempdir");
    let outside = outer.path().join("outside");
    let workspace = outer.path().join("workspace");
    std::fs::create_dir_all(&outside).expect("outside dir");
    std::fs::create_dir_all(workspace.join("existing_subdir")).expect("existing_subdir");
    std::fs::write(outside.join("Cargo.toml"), "[package]\n").expect("outside Cargo.toml");

    let tool = DapTool::new(
        DapToolConfig::new(&workspace)
            .with_adapter(dummy_adapter("codelldb", DapExecutionMode::OsConfined))
            .with_adapter(dummy_adapter("debugpy", DapExecutionMode::OsConfined)),
    );
    let session = SessionId::new(303);
    let grants = tool.descriptor().required_capabilities;
    let escaping = json!({
        "action": "launch",
        "program": "existing_subdir/../../outside/nonexistent/app.py"
    });

    let err = tool
        .execute(test_invocation(session, escaping, grants), test_ctx())
        .await
        .expect_err("escaping program must fail closed");
    assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
    assert!(
        tool.authority.lock().await.principals.is_empty(),
        "escaping program must not mutate session principals"
    );
}

#[tokio::test]
async fn connect_only_transports_fail_closed_in_confined_mode() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let session = SessionId::new(304);
    let tcp_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(dummy_adapter("remote", DapExecutionMode::OsConfined))
            .with_adapter_transport("remote", DapTransport::tcp_connect_loopback(4711)),
    );
    let launch = json!({ "action": "launch", "adapter": "remote", "program": "app" });

    let cap_err = tcp_tool
        .invocation_capabilities(&launch)
        .expect_err("connect_only TCP under OsConfined must fail invocation_capabilities");
    let expected_reason = if cfg!(windows) {
        "Windows cannot run a debug adapter in a sandbox"
    } else {
        "connect_only socket transport"
    };
    assert!(
        matches!(&cap_err, SdkError::CapabilityDenied(reason) if reason.contains(expected_reason)),
        "{cap_err:?}"
    );

    let exec_err = tcp_tool
        .execute(
            test_invocation(session, launch, tcp_tool.descriptor().required_capabilities),
            test_ctx(),
        )
        .await
        .expect_err("connect_only TCP under OsConfined must fail execute");
    assert!(
        matches!(&exec_err, SdkError::CapabilityDenied(reason) if reason.contains(expected_reason)),
        "{exec_err:?}"
    );
    assert!(tcp_tool.authority.lock().await.principals.is_empty());

    #[cfg(unix)]
    {
        let uds_tool = DapTool::new(
            DapToolConfig::new(tmp.path())
                .with_adapter(dummy_adapter("uds-remote", DapExecutionMode::OsConfined))
                .with_adapter_transport(
                    "uds-remote",
                    DapTransport::unix_socket_connect(tmp.path().join("ext.sock")),
                ),
        );
        let uds_launch = json!({ "action": "launch", "adapter": "uds-remote", "program": "app" });
        let uds_cap_err = uds_tool
            .invocation_capabilities(&uds_launch)
            .expect_err("connect_only UDS under OsConfined must fail invocation_capabilities");
        assert!(
            matches!(
                &uds_cap_err,
                SdkError::CapabilityDenied(reason) if reason.contains("connect_only socket transport")
            ),
            "{uds_cap_err:?}"
        );
        let uds_exec_err = uds_tool
            .execute(
                test_invocation(
                    session,
                    uds_launch,
                    uds_tool.descriptor().required_capabilities,
                ),
                test_ctx(),
            )
            .await
            .expect_err("connect_only UDS under OsConfined must fail execute");
        assert!(
            matches!(
                &uds_exec_err,
                SdkError::CapabilityDenied(reason) if reason.contains("connect_only socket transport")
            ),
            "{uds_exec_err:?}"
        );
        assert!(uds_tool.authority.lock().await.principals.is_empty());
    }
}

#[tokio::test]
async fn confined_socket_transports_enforce_network_and_write_authority_grants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scope = ResourceScope::Single(19);
    let session = SessionId::new(305);

    let ws_read = CapabilitySpec::FsRead {
        root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let no_net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: false,
    };
    let net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: true,
    };

    // Confined TCP tool advertises `allow_network: true` without unconfined host filesystem write.
    let tcp_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(dummy_adapter("tcp-sandbox", DapExecutionMode::OsConfined))
            .with_adapter_transport("tcp-sandbox", DapTransport::tcp_spawn_loopback())
            .with_authority_layers(layers_with(cap_set(scope, false, false, false)), scope),
    );
    let desc_caps = tcp_tool.descriptor().required_capabilities;
    assert!(desc_caps.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::ProcessSpawn {
            allow_network: true,
            ..
        }
    )));
    assert!(!desc_caps.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::FsWrite { root_handle, .. }
            if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
    )));

    let launch_tcp = json!({ "action": "launch", "adapter": "tcp-sandbox", "program": "app" });
    // Denied by authority_layers lacking `network_connect` (or Windows sandbox denial on Windows).
    let err = tcp_tool
        .execute(
            test_invocation(
                session,
                launch_tcp.clone(),
                vec![net_spawn.clone(), ws_read.clone()],
            ),
            test_ctx(),
        )
        .await
        .expect_err("confined TCP must deny when authority_layers lack network_connect");
    let expected_layer_reason = if cfg!(windows) {
        "Windows cannot run a debug adapter in a sandbox"
    } else {
        "NetworkConnect"
    };
    assert!(
        matches!(&err, SdkError::CapabilityDenied(reason) if reason.contains(expected_layer_reason)),
        "{err:?}"
    );
    assert!(tcp_tool.authority.lock().await.principals.is_empty());

    // Denied by invocation grants lacking `allow_network: true` (or Windows sandbox denial on Windows).
    let grants_tcp_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(dummy_adapter("tcp-sandbox", DapExecutionMode::OsConfined))
            .with_adapter_transport("tcp-sandbox", DapTransport::tcp_spawn_loopback())
            .with_require_invocation_grants(true),
    );
    let err = grants_tcp_tool
        .execute(
            test_invocation(
                session,
                launch_tcp,
                vec![no_net_spawn.clone(), ws_read.clone()],
            ),
            test_ctx(),
        )
        .await
        .expect_err("confined TCP must deny when invocation grants lack allow_network");
    let expected_grant_reason = if cfg!(windows) {
        "Windows cannot run a debug adapter in a sandbox"
    } else {
        "allow_network=true"
    };
    assert!(
        matches!(&err, SdkError::CapabilityDenied(reason) if reason.contains(expected_grant_reason)),
        "{err:?}"
    );
    assert!(grants_tcp_tool.authority.lock().await.principals.is_empty());

    // Confined UDS fails closed at descriptor, invocation_capabilities, and execute without
    // advertising FsWrite or network grants.
    let uds_tool = DapTool::new(
        DapToolConfig::new(tmp.path())
            .with_adapter(dummy_adapter("uds-sandbox", DapExecutionMode::OsConfined))
            .with_adapter_transport("uds-sandbox", DapTransport::unix_socket_spawn(None))
            .with_require_invocation_grants(true),
    );
    let uds_desc_caps = uds_tool.descriptor().required_capabilities;
    assert!(
        !uds_desc_caps
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. })),
        "confined UDS descriptor must not advertise FsWrite: {uds_desc_caps:?}"
    );
    assert!(
        !uds_desc_caps.iter().any(|cap| matches!(
            cap,
            CapabilitySpec::ProcessSpawn {
                allow_network: true,
                ..
            }
        )),
        "confined UDS descriptor must not advertise allow_network: {uds_desc_caps:?}"
    );

    let launch_uds = json!({ "action": "launch", "adapter": "uds-sandbox", "program": "app" });
    let expected_uds_reason = if cfg!(windows) {
        "Windows cannot run a debug adapter in a sandbox"
    } else {
        "Unix domain socket DAP transport cannot run under OsConfined mode"
    };
    let cap_err = uds_tool
        .invocation_capabilities(&launch_uds)
        .expect_err("confined UDS must fail closed in invocation_capabilities");
    assert!(
        matches!(&cap_err, SdkError::CapabilityDenied(reason) if reason.contains(expected_uds_reason)),
        "{cap_err:?}"
    );
    let err = uds_tool
        .execute(
            test_invocation(session, launch_uds, vec![net_spawn, ws_read]),
            test_ctx(),
        )
        .await
        .expect_err("confined UDS must fail closed in execute");
    assert!(
        matches!(&err, SdkError::CapabilityDenied(reason) if reason.contains(expected_uds_reason)),
        "{err:?}"
    );
    assert!(uds_tool.authority.lock().await.principals.is_empty());
}

#[test]
fn confined_socket_spec_and_kernel_checks_enforce_network_and_strict_write_scope() {
    let scope = ResourceScope::Single(23);
    let net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: true,
    };
    let no_net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DAP_ADAPTER_PROGRAM_HANDLE)],
        allow_network: false,
    };
    let debug_ctrl_net_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![static_handle(DEBUG_CONTROL_HANDLE)],
        allow_network: true,
    };

    // Kernel checks fail closed with specific reasons on every OS (including Windows).
    let no_net_err = authorize_confined_socket_with_kernel(
        DebugAction::Launch,
        true,
        false,
        &layers_with(cap_set(scope, false, false, false)),
        scope,
    )
    .expect_err("missing network_connect must fail");
    assert!(
        matches!(&no_net_err, DapError::CapabilityDenied { reason, .. } if reason.contains("NetworkConnect")),
        "{no_net_err:?}"
    );
    let no_write_err = authorize_confined_socket_with_kernel(
        DebugAction::Launch,
        true,
        true,
        &layers_with(cap_set(scope, false, true, false)),
        scope,
    )
    .expect_err("missing fs_write must fail");
    assert!(
        matches!(&no_write_err, DapError::CapabilityDenied { reason, .. } if reason.contains("FsWrite")),
        "{no_write_err:?}"
    );

    // Spec checks enforce `allow_network: true` on `dap-adapter` handle.
    for bad_spawn in [no_net_spawn, debug_ctrl_net_spawn] {
        let err =
            authorize_confined_socket_from_specs(DebugAction::Launch, true, false, &[bad_spawn])
                .expect_err("missing network-enabled dap-adapter ProcessSpawn must fail");
        assert!(
            matches!(&err, DapError::CapabilityDenied { reason, .. } if reason.contains("allow_network=true")),
            "{err:?}"
        );
    }

    // Spec checks reject unrelated FsWrite roots, restricted subpaths, and capped byte budgets.
    let invalid_writes = [
        CapabilitySpec::FsWrite {
            root_handle: static_handle("unrelated-root"),
            subpath: None,
            max_write_bytes: None,
        },
        CapabilitySpec::FsWrite {
            root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
            subpath: Some(RelativeResourcePath::parse("subdir").expect("subpath")),
            max_write_bytes: None,
        },
        CapabilitySpec::FsWrite {
            root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
            subpath: None,
            max_write_bytes: Some(0),
        },
        CapabilitySpec::FsWrite {
            root_handle: static_handle(WORKSPACE_ROOT_HANDLE),
            subpath: None,
            max_write_bytes: Some(1024),
        },
    ];
    for bad_write in invalid_writes {
        let err = authorize_confined_socket_from_specs(
            DebugAction::Launch,
            true,
            true,
            &[net_spawn.clone(), bad_write],
        )
        .expect_err("insufficient FsWrite grant must be rejected");
        assert!(
            matches!(&err, DapError::CapabilityDenied { reason, .. } if reason.contains("FsWrite")),
            "{err:?}"
        );
    }

    // Unrestricted workspace-root or host-filesystem FsWrite passes.
    for valid_root in [WORKSPACE_ROOT_HANDLE, HOST_FILESYSTEM_HANDLE] {
        authorize_confined_socket_from_specs(
            DebugAction::Launch,
            true,
            true,
            &[
                net_spawn.clone(),
                CapabilitySpec::FsWrite {
                    root_handle: static_handle(valid_root),
                    subpath: None,
                    max_write_bytes: None,
                },
            ],
        )
        .expect("unrestricted FsWrite on authorized root must pass");
    }
}

#[test]
fn build_dap_output_and_custom_response_sanitize_escape_sequences_in_object_keys() {
    use super::render::{build_dap_output, format_custom_response};

    let cls = classify_debug_action(DebugAction::CustomRequest, None);
    let raw_body = json!({
        "\u{1b}[31mtopKey\u{1b}[0m": "\u{1b}[32mtopVal\u{1b}[0m",
        "nested": {
            "\u{1b}]0;title-inject\u{7}innerKey": [
                { "\u{1b}[1marrayObjKey\u{1b}[0m": "\u{1b}[33marrayVal\u{1b}[0m" }
            ]
        }
    });

    let rendered = format_custom_response("echoCustom", &raw_body);
    assert!(
        !rendered.contains('\u{1b}'),
        "rendered leaked ESC: {rendered:?}"
    );
    assert!(
        !rendered.contains("\\u001b"),
        "rendered leaked escaped ESC: {rendered:?}"
    );
    assert!(rendered.contains("topKey"));
    assert!(rendered.contains("innerKey"));
    assert!(rendered.contains("arrayObjKey"));

    let out = build_dap_output(&rendered, &cls, json!({ "customBody": raw_body }));
    let custom = &out.details_json["customBody"];
    assert_eq!(custom["topKey"], "topVal");
    assert_eq!(custom["nested"]["innerKey"][0]["arrayObjKey"], "arrayVal");
    let serialized = serde_json::to_string(&out.details_json).expect("serialize details_json");
    assert!(
        !serialized.contains("\\u001b") && !serialized.contains('\u{1b}'),
        "details_json must contain zero escape sequences in keys or values: {serialized}"
    );
}

#[test]
fn confinement_policy_validation_rejects_network_with_unix_sockets_enabled() {
    use oms_confinement::ConfinementPolicy;

    let scope = ResourceScope::Single(29);
    let caps = cap_set(scope, false, true, true);
    let domain = AuthorizationDomain::new("dap-unix-sock-policy").expect("domain");
    let principal = DapAdapterPrincipal::attenuate(
        "tcp-adapter",
        SessionId::new(309),
        domain.clone(),
        caps,
        caps,
    )
    .expect("attenuate");

    // Default `ConfinementPolicy::new` leaves `allow_unix_sockets == true`; enabling network
    // without disabling Unix sockets must fail closed.
    let unsafe_policy =
        ConfinementPolicy::new("/usr/bin/true", domain.as_str()).with_allow_network(true);
    let err = principal
        .validate_confinement_policy(&unsafe_policy)
        .expect_err("network policy with allow_unix_sockets=true must fail closed");
    assert!(
        matches!(&err, DapError::InvalidPolicy { reason, .. } if reason.contains("allow_unix_sockets")),
        "{err:?}"
    );

    let safe_policy = unsafe_policy.with_allow_unix_sockets(false);
    principal
        .validate_confinement_policy(&safe_policy)
        .expect("network policy with allow_unix_sockets=false must pass");
}
