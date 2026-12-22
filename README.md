# oms-tool-dap

Debug Adapter Protocol tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It manages debug sessions: launch or attach, set breakpoints, step, and inspect stacks, variables, memory and output. It works on Linux, macOS and Windows. On Windows, adapters run only without a sandbox.

## Use

```bash
oms-next module enable dap --apply
```

The tool is named `debug`. Its `action` argument takes:

- Inspect: `sessions`, `threads`, `stack_trace`, `scopes`, `variables`, `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`
- Control: `launch`, `attach`, `set_breakpoint`, `remove_breakpoint`, `set_instruction_breakpoint`, `continue`, `step_over`, `step_in`, `step_out`, `pause`, `evaluate`, `disconnect`, `terminate`

`disconnect` ends a program that the session launched, and lets one that it attached to go on. `terminate` ends both.

You need to install a debug adapter, such as `lldb-dap`. None is bundled. The standalone `oms-tool-dap` binary takes its path in `--adapter-bin`, with one `--adapter-arg` per argument.

In `oms-next`, list your adapters in the [config](https://github.com/Oh-My-Soup/oms-next/blob/main/docs/cli.md#language-servers-and-debug-adapters). A call chooses one with `adapter`, or by the file extension of `program`. The approval prompt shows the program, working directory, source file and address that a call names, and says when the adapter is not sandboxed. Paths must be in the workspace.

If an adapter ends or does not answer in time during a request, the call reports that the outcome is unknown.

Terminal control sequences, such as colors, are removed from program output, variable values and all other results.

## Sandbox

The debug adapter runs in the sandbox of Linux or macOS by default. There it can read the workspace and the system libraries. It has no network and cannot write files, start other processes or debug them. On Linux it is limited to 512 MiB of address space. If the system cannot set up the sandbox, the adapter is not started and the call returns an error.

The sandbox on Windows cannot give an adapter access to the workspace. Sandboxed adapters are refused there, and the error names the setting that turns the sandbox off.

Adapters that start or attach to a real process, such as `lldb-dap`, need more than that. To run one without the sandbox, pass `--unconfined` to the standalone binary, or set `confined = false` for the adapter in the config of `oms-next`. In Rust, use `DapExecutionMode::CleanEnvProcess`. The adapter and the debugged program then have your full access to files and network. The tool description says so.

In both cases the adapter belongs to one session. `DapTool::revoke_session` kills it with its child processes and refuses later calls of that session.

## Permissions

- Process: run the debug adapter (`dap-adapter`) and debug control (`debug-control`), without network access
- Files: read and list the workspace, including subdirectories
- Delegation: pass on workspace read access and permission to run the debug adapter without network access, one level deep

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
