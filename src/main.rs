//! `oms-tool-dap` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).
//!
//! Performs zero filesystem I/O prior to tool invocation so `oms-store` zero-capability
//! Landlock/seccomp handshake smoke-tests and `oms-runtime` `ConfinedRpc` work out of the box.

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode, time::Duration};

use oms_contracts::ConnectionEpoch;
use oms_tool_dap::{DapExecutionMode, DapToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    adapter_name: String,
    adapter_bin: Option<PathBuf>,
    adapter_args: Vec<String>,
    timeout_ms: Option<u64>,
    max_frame_bytes: Option<usize>,
    max_output_bytes: Option<usize>,
    confined: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut adapter_name = "dap-adapter".to_owned();
    let mut adapter_bin: Option<PathBuf> = None;
    let mut adapter_args: Vec<String> = Vec::new();
    let mut timeout_ms: Option<u64> = None;
    let mut max_frame_bytes: Option<usize> = None;
    let mut max_output_bytes: Option<usize> = None;
    let mut confined = false;

    while let Some(arg) = iter.next() {
        if arg == "--handshake" {
            // Explicit handshake flag accepted for confined startup compatibility.
        } else if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--adapter-name" {
            adapter_name = iter
                .next()
                .ok_or_else(|| "missing value for --adapter-name".to_owned())?;
        } else if let Some(val) = arg.strip_prefix("--adapter-name=") {
            val.clone_into(&mut adapter_name);
        } else if arg == "--adapter-bin" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --adapter-bin".to_owned())?;
            adapter_bin = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--adapter-bin=") {
            adapter_bin = Some(PathBuf::from(val));
        } else if arg == "--adapter-arg" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --adapter-arg".to_owned())?;
            adapter_args.push(val);
        } else if let Some(val) = arg.strip_prefix("--adapter-arg=") {
            adapter_args.push(val.to_owned());
        } else if arg == "--timeout-ms" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --timeout-ms".to_owned())?;
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if arg == "--max-frame-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-frame-bytes".to_owned())?;
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--max-output-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-output-bytes".to_owned())?;
            max_output_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-output-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-output-bytes=") {
            max_output_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-output-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--confined" {
            confined = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = workspace_dir
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from("/workspace")));

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        adapter_name,
        adapter_bin,
        adapter_args,
        timeout_ms,
        max_frame_bytes,
        max_output_bytes,
        confined,
    })
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("oms-tool-dap: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = DapToolConfig::new(opts.workspace_dir);
    if let Some(bin) = opts.adapter_bin {
        config = config.with_adapter_command(opts.adapter_name, bin, opts.adapter_args);
    }
    if let Some(ms) = opts.timeout_ms {
        config = config.with_request_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(max_frame) = opts.max_frame_bytes {
        config = config.with_max_frame_bytes(max_frame);
    }
    if let Some(max_out) = opts.max_output_bytes {
        config = config.with_max_output_bytes(max_out);
    }
    if opts.confined {
        config = config.with_execution_mode(DapExecutionMode::OsConfined);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-dap: failed to build Tokio current_thread runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-dap: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
