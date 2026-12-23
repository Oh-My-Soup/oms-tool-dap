//! Confined-safe `Content-Length`-framed Debug Adapter Protocol mock binary
//! (`oms_mock_dap_adapter`) for live subprocess integration testing.
//!
//! Speaks exact DAP wire messages (`seq`, `type: "request" | "response" | "event"`,
//! `command`, `event`) over stdin/stdout with zero ambient filesystem, network, or
//! subprocess syscalls so it runs cleanly inside `oms-confinement` (Landlock + seccomp-BPF).

#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, reason = "test code")]

use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Write},
};

use serde_json::{Value, json};

struct MockAdapterState {
    next_seq: u64,
    next_bp_id: u64,
    program: String,
    active_source: String,
    stop_on_entry: bool,
    current_line: u64,
    continue_count: u64,
    breakpoints: BTreeMap<String, Vec<(u64, u64)>>, // source_path -> Vec<(bp_id, line)>
    /// The request that is answered after `configurationDone`.
    waiting_launch: Option<u64>,
    should_exit: bool,
}

impl MockAdapterState {
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }
}

fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut saw_any = false;

    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            if !saw_any {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF in DAP header",
            ));
        }
        saw_any = true;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }

    let len = content_length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let val: Value = serde_json::from_slice(&body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(Some(val))
}

fn write_frame<W: Write>(writer: &mut W, msg: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(msg)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

fn send_response<W: Write>(
    state: &mut MockAdapterState,
    out: &mut W,
    request_seq: u64,
    command: &str,
    body: Option<Value>,
) -> io::Result<()> {
    let seq = state.alloc_seq();
    let mut msg = json!({
        "seq": seq,
        "type": "response",
        "request_seq": request_seq,
        "success": true,
        "command": command,
    });
    if let Some(payload) = body {
        msg["body"] = payload;
    }
    write_frame(out, &msg)
}

fn send_refusal<W: Write>(
    state: &mut MockAdapterState,
    out: &mut W,
    request_seq: u64,
    command: &str,
    message: &str,
) -> io::Result<()> {
    let refusal = json!({
        "seq": state.alloc_seq(),
        "type": "response",
        "request_seq": request_seq,
        "success": false,
        "command": command,
        "message": message,
    });
    write_frame(out, &refusal)
}

fn send_event<W: Write>(
    state: &mut MockAdapterState,
    out: &mut W,
    event: &str,
    body: Value,
) -> io::Result<()> {
    let seq = state.alloc_seq();
    let mut msg = json!({
        "seq": seq,
        "type": "event",
        "event": event,
    });
    msg["body"] = body;
    write_frame(out, &msg)
}

fn handle_request<W: Write>(
    state: &mut MockAdapterState,
    msg: &Value,
    out: &mut W,
) -> io::Result<()> {
    if msg.get("type").and_then(Value::as_str) != Some("request") {
        return Ok(());
    }
    let request_seq = msg.get("seq").and_then(Value::as_u64).unwrap_or(0);
    let command = msg
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let args = msg.get("arguments").cloned().unwrap_or_else(|| json!({}));

    match command.as_str() {
        "initialize" => {
            send_response(
                state,
                out,
                request_seq,
                "initialize",
                Some(json!({
                    "supportsConfigurationDoneRequest": true,
                    "supportsConditionalBreakpoints": true,
                    "supportsInstructionBreakpoints": true,
                    "supportsDisassembleRequest": true,
                    "supportsReadMemoryRequest": true,
                    "supportsLoadedSourcesRequest": true,
                    "supportsModulesRequest": true,
                    "supportsTerminateRequest": true,
                    "supportsEvaluateForHovers": true,
                })),
            )?;
        }

        "launch" => {
            if let Some(prog) = args.get("program").and_then(Value::as_str) {
                prog.clone_into(&mut state.program);
                state.active_source = format!("{prog}.rs");
            }
            state.stop_on_entry = args
                .get("stopOnEntry")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if has_flag("--answer-launch-late") {
                state.waiting_launch = Some(request_seq);
            } else {
                send_response(state, out, request_seq, "launch", None)?;
            }
            send_event(state, out, "initialized", json!({}))?;
            send_event(
                state,
                out,
                "output",
                json!({
                    "category": "console",
                    "output": format!("mock-dap: launched {}\n", state.program),
                }),
            )?;
        }

        "attach" => {
            send_response(state, out, request_seq, "attach", None)?;
            send_event(state, out, "initialized", json!({}))?;
            send_event(
                state,
                out,
                "stopped",
                json!({
                    "reason": "attach",
                    "threadId": 1,
                    "allThreadsStopped": true,
                }),
            )?;
        }

        "configurationDone" => {
            send_response(state, out, request_seq, "configurationDone", None)?;
            if let Some(launch_seq) = state.waiting_launch.take() {
                send_response(state, out, launch_seq, "launch", None)?;
            }
            if state.stop_on_entry {
                send_event(
                    state,
                    out,
                    "stopped",
                    json!({
                        "reason": "entry",
                        "description": "Stopped on entry",
                        "threadId": 1,
                        "allThreadsStopped": true,
                    }),
                )?;
            }
        }

        "setBreakpoints" => {
            let src_path = args
                .pointer("/source/path")
                .and_then(Value::as_str)
                .unwrap_or("src/main.rs")
                .to_owned();
            state.active_source.clone_from(&src_path);

            let req_bps = args
                .get("breakpoints")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if req_bps
                .iter()
                .any(|bp| bp.get("condition") == Some(&json!("x ===")))
            {
                return send_refusal(state, out, request_seq, &command, "invalid condition");
            }

            let mut stored = Vec::with_capacity(req_bps.len());
            let mut wire_bps = Vec::with_capacity(req_bps.len());
            for bp in req_bps {
                let line = bp.get("line").and_then(Value::as_u64).unwrap_or(1);
                let id = state.next_bp_id;
                state.next_bp_id += 1;
                stored.push((id, line));
                let bp_json = json!({
                    "id": id,
                    "verified": true,
                    "line": line,
                    "source": { "path": src_path },
                });
                wire_bps.push(bp_json.clone());
                send_event(
                    state,
                    out,
                    "breakpoint",
                    json!({
                        "reason": "changed",
                        "breakpoint": bp_json,
                    }),
                )?;
            }
            if let Some(&(_, first_line)) = stored.first() {
                state.current_line = first_line;
            }
            state.breakpoints.insert(src_path, stored);
            send_response(
                state,
                out,
                request_seq,
                "setBreakpoints",
                Some(json!({ "breakpoints": wire_bps })),
            )?;
        }

        "setInstructionBreakpoints" => {
            let req_bps = args
                .get("breakpoints")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut wire_bps = Vec::with_capacity(req_bps.len());
            for bp in req_bps {
                let id = state.next_bp_id;
                state.next_bp_id += 1;
                let iref = bp
                    .get("instructionReference")
                    .and_then(Value::as_str)
                    .unwrap_or("0x401000");
                wire_bps.push(json!({
                    "id": id,
                    "verified": true,
                    "instructionReference": iref,
                }));
            }
            send_response(
                state,
                out,
                request_seq,
                "setInstructionBreakpoints",
                Some(json!({ "breakpoints": wire_bps })),
            )?;
        }

        "continue" if has_flag("--break-connection") => {
            send_response(state, out, request_seq, "continue", None)?;
            out.write_all(b"no frame\r\n\r\n")?;
            out.flush()?;
            live_on();
        }

        "continue" => {
            state.continue_count += 1;
            send_response(
                state,
                out,
                request_seq,
                "continue",
                Some(json!({ "allThreadsContinued": true })),
            )?;
            send_event(
                state,
                out,
                "continued",
                json!({ "threadId": 1, "allThreadsContinued": true }),
            )?;

            let first_bp = state
                .breakpoints
                .values()
                .flat_map(|entries| entries.iter())
                .next()
                .copied();

            if state.continue_count == 1 {
                if let Some((bp_id, bp_line)) = first_bp {
                    state.current_line = bp_line;
                    send_event(
                        state,
                        out,
                        "output",
                        json!({
                            "category": "stdout",
                            "output": "debuggee: hitting breakpoint...\n",
                        }),
                    )?;
                    send_event(
                        state,
                        out,
                        "stopped",
                        json!({
                            "reason": "breakpoint",
                            "description": "Paused on breakpoint",
                            "threadId": 1,
                            "allThreadsStopped": true,
                            "hitBreakpointIds": [bp_id],
                        }),
                    )?;
                    return Ok(());
                }
            }

            // Otherwise run to clean completion!
            send_event(
                state,
                out,
                "output",
                json!({
                    "category": "stdout",
                    "output": "debuggee: finished with answer=42\n",
                }),
            )?;
            send_event(state, out, "exited", json!({ "exitCode": 0 }))?;
            send_event(state, out, "terminated", json!({}))?;
        }

        "next" | "stepIn" | "stepOut" => {
            state.current_line += 1;
            send_response(state, out, request_seq, &command, None)?;
            send_event(
                state,
                out,
                "stopped",
                json!({
                    "reason": "step",
                    "threadId": 1,
                    "allThreadsStopped": true,
                }),
            )?;
        }

        "pause" => {
            send_response(state, out, request_seq, "pause", None)?;
            if has_flag("--ignore-pause") {
                return Ok(());
            }
            send_event(
                state,
                out,
                "stopped",
                json!({
                    "reason": "pause",
                    "threadId": 1,
                    "allThreadsStopped": true,
                }),
            )?;
        }

        "threads" => {
            send_response(
                state,
                out,
                request_seq,
                "threads",
                Some(json!({
                    "threads": [
                        { "id": 1, "name": "main" },
                        { "id": 2, "name": "worker-1" }
                    ]
                })),
            )?;
        }

        "stackTrace" => {
            send_response(
                state,
                out,
                request_seq,
                "stackTrace",
                Some(json!({
                    "stackFrames": [
                        {
                            "id": TOP_FRAME_ID,
                            "name": "compute_target",
                            "source": {
                                "name": "main.rs",
                                "path": state.active_source,
                            },
                            "line": state.current_line,
                            "column": 5,
                            "instructionPointerReference": "0x401000"
                        },
                        {
                            "id": TOP_FRAME_ID + 1,
                            "name": "main",
                            "source": {
                                "name": "main.rs",
                                "path": state.active_source,
                            },
                            "line": 3,
                            "column": 5,
                            "instructionPointerReference": "0x401040"
                        }
                    ],
                    "totalFrames": 2
                })),
            )?;
        }

        "scopes" if args.get("frameId").and_then(Value::as_u64) != Some(TOP_FRAME_ID) => {
            send_refusal(state, out, request_seq, &command, "no such frame")?;
        }

        "scopes" => {
            send_response(
                state,
                out,
                request_seq,
                "scopes",
                Some(json!({
                    "scopes": [
                        {
                            "name": "Locals",
                            "variablesReference": 200,
                            "expensive": false,
                            "presentationHint": "locals"
                        },
                        {
                            "name": "Arguments",
                            "variablesReference": 201,
                            "expensive": false,
                            "presentationHint": "arguments"
                        }
                    ]
                })),
            )?;
        }

        "variables" => {
            let vref = args
                .get("variablesReference")
                .and_then(Value::as_u64)
                .unwrap_or(200);
            let vars = if vref == 201 {
                json!([
                    {
                        "name": "seed",
                        "value": "7",
                        "type": "i32",
                        "variablesReference": 0
                    }
                ])
            } else {
                json!([
                    {
                        "name": "counter",
                        "value": "42",
                        "type": "i32",
                        "variablesReference": 0,
                        "memoryReference": "0x7fff0000"
                    },
                    {
                        "name": "tag",
                        "value": "\"oms-dap\"",
                        "type": "&str",
                        "variablesReference": 0
                    }
                ])
            };
            send_response(
                state,
                out,
                request_seq,
                "variables",
                Some(json!({ "variables": vars })),
            )?;
        }

        "evaluate" => {
            let expr = args
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if expr == "crash_adapter" {
                state.should_exit = true;
                return Ok(());
            }
            let ctx = args
                .get("context")
                .and_then(Value::as_str)
                .unwrap_or("repl");

            if expr == "emit_flood_output" {
                // Emit 10 chunks of 256 bytes (2560 bytes total) to exercise bounded output ring eviction!
                let chunk = "0123456789abcdef".repeat(16);
                for _ in 0..10 {
                    send_event(
                        state,
                        out,
                        "output",
                        json!({ "category": "stdout", "output": chunk }),
                    )?;
                }
            }

            if expr == "emit_color_output" {
                // One escape sequence is split over two events.
                for chunk in ["\x1b[32mpassed\x1b[", "0m\n"] {
                    send_event(
                        state,
                        out,
                        "output",
                        json!({ "category": "stdout", "output": chunk }),
                    )?;
                }
            }

            let val = if expr.trim() == "counter + 1" {
                "43".to_owned()
            } else {
                format!("[{ctx}] {expr} => 42")
            };
            send_response(
                state,
                out,
                request_seq,
                "evaluate",
                Some(json!({
                    "result": val,
                    "type": "i32",
                    "variablesReference": 0
                })),
            )?;
        }

        "disassemble" => {
            let mem_ref = args
                .get("memoryReference")
                .and_then(Value::as_str)
                .unwrap_or("0x401000");
            send_response(
                state,
                out,
                request_seq,
                "disassemble",
                Some(json!({
                    "instructions": [
                        {
                            "address": mem_ref,
                            "instructionBytes": "55",
                            "instruction": "push rbp",
                            "symbol": "compute_target",
                            "line": state.current_line
                        }
                    ]
                })),
            )?;
        }

        "readMemory" => {
            let mem_ref = args
                .get("memoryReference")
                .and_then(Value::as_str)
                .unwrap_or("0x7fff0000");
            // Base64 for "OMS_DAP!" = "T01TX0RBQCE="
            send_response(
                state,
                out,
                request_seq,
                "readMemory",
                Some(json!({
                    "address": mem_ref,
                    "unreadableBytes": 0,
                    "data": "T01TX0RBQCE="
                })),
            )?;
        }

        "loadedSources" => {
            send_response(
                state,
                out,
                request_seq,
                "loadedSources",
                Some(json!({
                    "sources": [{
                        "name": "main.rs",
                        "path": state.active_source,
                    }]
                })),
            )?;
        }

        "modules" => {
            send_response(
                state,
                out,
                request_seq,
                "modules",
                Some(json!({
                    "modules": [{
                        "id": 1,
                        "name": "app",
                        "path": state.program,
                        "symbolStatus": "Symbols loaded.",
                        "addressRange": "0x400000-0x405000"
                    }]
                })),
            )?;
        }

        "terminate" => {
            send_response(state, out, request_seq, "terminate", None)?;
            send_event(state, out, "terminated", json!({}))?;
        }

        "disconnect" if has_flag("--ignore-disconnect") => {}

        "disconnect" => {
            send_response(state, out, request_seq, "disconnect", None)?;
            state.should_exit = true;
        }

        other => {
            let message = format!("unsupported mock DAP command `{other}`");
            send_refusal(state, out, request_seq, other, &message)?;
        }
    }

    Ok(())
}

/// The ID of the innermost stack frame. The one below it has the next number.
const TOP_FRAME_ID: u64 = 7;

/// - `--answer-launch-late`: answer `launch` only after `configurationDone`, as debugpy does.
/// - `--ignore-pause`: take `pause` without stopping the program.
/// - `--ignore-disconnect`: never answer `disconnect`.
/// - `--break-connection`: answer `continue`, then break the protocol and live on.
/// - `--read-nothing`: live without reading a request.
fn has_flag(flag: &str) -> bool {
    std::env::args().any(|arg| arg == flag)
}

/// Do nothing until somebody kills the adapter, also after its input was closed.
fn live_on() -> ! {
    loop {
        std::thread::park();
    }
}

fn main() {
    if has_flag("--read-nothing") {
        live_on();
    }
    let mut state = MockAdapterState {
        next_seq: 1,
        next_bp_id: 1,
        program: "/workspace/app".to_owned(),
        active_source: "/workspace/src/main.rs".to_owned(),
        stop_on_entry: false,
        current_line: 10,
        continue_count: 0,
        breakpoints: BTreeMap::new(),
        waiting_launch: None,
        should_exit: false,
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while !state.should_exit {
        match read_frame(&mut reader) {
            Ok(Some(msg)) => {
                if handle_request(&mut state, &msg, &mut writer).is_err() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}
