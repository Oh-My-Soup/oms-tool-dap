# oms-tool-dap

Debug Adapter Protocol tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It manages debug sessions: launch or attach, set breakpoints, step, and inspect stacks, variables, memory and output.

## Use

```bash
oms-next module enable dap --apply
```

The tool is named `debug`. Its `action` argument takes:

- Inspect: `sessions`, `threads`, `stack_trace`, `scopes`, `variables`, `disassemble`, `read_memory`, `loaded_sources`, `modules`, `output`
- Control: `launch`, `attach`, `set_breakpoint`, `remove_breakpoint`, `set_instruction_breakpoint`, `continue`, `step_over`, `step_in`, `step_out`, `pause`, `evaluate`, `disconnect`, `terminate`

You need to install a debug adapter, such as `lldb-dap`. None is bundled. The standalone `oms-tool-dap` binary takes its path in `--adapter-bin`, with one `--adapter-arg` per argument. `oms-next` currently registers the tool without an adapter path, so `launch` and `attach` fail there.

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
