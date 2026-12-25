//! Confined-safe `Content-Length`-framed Debug Adapter Protocol mock binary
//! (`oms_mock_dap_adapter`) for live subprocess integration testing across stdio, localhost TCP,
//! and Unix domain socket (`#[cfg(unix)]`) transports.
//!
//! Speaks exact DAP wire messages (`seq`, `type: "request" | "response" | "event"`,
//! `command`, `event`) with zero ambient filesystem, network, or subprocess syscalls in stdio
//! mode so it runs cleanly inside `oms-confinement` (Landlock + seccomp-BPF).

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stdout,
    reason = "mock TCP DAP adapter announces its listening port on stdout"
)]

use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    sync::atomic::{AtomicU64, Ordering},
};

use base64::Engine as _;
use serde_json::{Value, json};

static CONNECTION_COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockAdapterState {
    connection_id: u64,
    next_seq: u64,
    next_bp_id: u64,
    program: String,
    active_source: String,
    stop_on_entry: bool,
    current_line: u64,
    continue_count: u64,
    breakpoints: BTreeMap<String, Vec<(u64, u64)>>, // source_path -> Vec<(bp_id, line)>
    function_breakpoints: Vec<(u64, String)>,
    instruction_breakpoints: Vec<(u64, String)>,
    data_breakpoints: Vec<(u64, String)>,
    memory: BTreeMap<String, Vec<u8>>,
    /// The request that is answered after `configurationDone`.
    waiting_launch: Option<u64>,
    should_exit: bool,
}

impl MockAdapterState {
    fn new(connection_id: u64) -> Self {
        Self {
            connection_id,
            next_seq: 1,
            next_bp_id: 1,
            program: "/workspace/app".to_owned(),
            active_source: "/workspace/src/main.rs".to_owned(),
            stop_on_entry: false,
            current_line: 10,
            continue_count: 0,
            breakpoints: BTreeMap::new(),
            function_breakpoints: Vec::new(),
            instruction_breakpoints: Vec::new(),
            data_breakpoints: Vec::new(),
            memory: BTreeMap::new(),
            waiting_launch: None,
            should_exit: false,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    fn alloc_bp_id(&mut self) -> u64 {
        let id = self.next_bp_id;
        self.next_bp_id += 1;
        id
    }
}

fn ack_named_breakpoints(
    state: &mut MockAdapterState,
    args: &Value,
    field: &str,
    fallback: &str,
    verb: &str,
) -> (Vec<(u64, String)>, Vec<Value>) {
    let req_bps = args
        .get("breakpoints")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut stored = Vec::with_capacity(req_bps.len());
    let mut wire_bps = Vec::with_capacity(req_bps.len());
    for bp in req_bps {
        let label = bp
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or(fallback)
            .to_owned();
        let id = state.alloc_bp_id();
        stored.push((id, label.clone()));
        wire_bps
            .push(json!({ "id": id, "verified": true, "message": format!("{verb} `{label}`") }));
    }
    (stored, wire_bps)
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
        if let Some(obj) = msg.as_object_mut() {
            obj.insert("body".to_owned(), payload);
        }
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
    let mut msg = json!({ "seq": seq, "type": "event", "event": event });
    if let Some(obj) = msg.as_object_mut() {
        obj.insert("body".to_owned(), body);
    }
    write_frame(out, &msg)
}

fn send_stopped<W: Write>(
    state: &mut MockAdapterState,
    out: &mut W,
    reason: &str,
) -> io::Result<()> {
    send_event(
        state,
        out,
        "stopped",
        json!({ "reason": reason, "threadId": 1, "allThreadsStopped": true }),
    )
}

fn send_output<W: Write>(
    state: &mut MockAdapterState,
    out: &mut W,
    category: &str,
    output: &str,
) -> io::Result<()> {
    send_event(
        state,
        out,
        "output",
        json!({ "category": category, "output": output }),
    )
}

fn handle_request<R: BufRead, W: Write>(
    state: &mut MockAdapterState,
    msg: &Value,
    reader: &mut R,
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
                    "supportsFunctionBreakpoints": !has_flag("--no-function-breakpoints"),
                    "supportsConditionalBreakpoints": true,
                    "supportsInstructionBreakpoints": true,
                    "supportsDataBreakpoints": !has_flag("--no-data-breakpoints"),
                    "supportsDisassembleRequest": true,
                    "supportsReadMemoryRequest": true,
                    "supportsWriteMemoryRequest": !has_flag("--no-write-memory"),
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
            let launch_msg = format!("mock-dap: launched {}\n", state.program);
            send_output(state, out, "console", &launch_msg)?;
        }

        "attach" => {
            send_response(state, out, request_seq, "attach", None)?;
            send_event(state, out, "initialized", json!({}))?;
            send_stopped(state, out, "attach")?;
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

        "setFunctionBreakpoints" => {
            let (stored, wire_bps) =
                ack_named_breakpoints(state, &args, "name", "unknown", "bound function");
            state.function_breakpoints = stored;
            send_response(
                state,
                out,
                request_seq,
                &command,
                Some(json!({ "breakpoints": wire_bps })),
            )?;
        }

        "setInstructionBreakpoints" => {
            let req_bps = args
                .get("breakpoints")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut stored = Vec::with_capacity(req_bps.len());
            let mut wire_bps = Vec::with_capacity(req_bps.len());
            for bp in req_bps {
                let id = state.alloc_bp_id();
                let iref = bp
                    .get("instructionReference")
                    .and_then(Value::as_str)
                    .unwrap_or("0x401000")
                    .to_owned();
                stored.push((id, iref.clone()));
                wire_bps.push(json!({ "id": id, "verified": true, "instructionReference": iref }));
            }
            state.instruction_breakpoints = stored;
            send_response(
                state,
                out,
                request_seq,
                &command,
                Some(json!({ "breakpoints": wire_bps })),
            )?;
        }

        "dataBreakpointInfo" => {
            let name = args.get("name").and_then(Value::as_str).unwrap_or("var");
            let body = if name == "unwatchable" {
                json!({ "dataId": null, "description": "Expression cannot be watched" })
            } else {
                json!({
                    "dataId": format!("watch:{name}"),
                    "description": format!("Watchpoint for `{name}`"),
                    "accessTypes": ["read", "write", "readWrite"],
                    "canPersist": false,
                })
            };
            send_response(state, out, request_seq, &command, Some(body))?;
        }

        "setDataBreakpoints" => {
            let (stored, wire_bps) =
                ack_named_breakpoints(state, &args, "dataId", "watch:unknown", "watching");
            state.data_breakpoints = stored;
            send_response(
                state,
                out,
                request_seq,
                &command,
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
                    send_output(state, out, "stdout", "debuggee: hitting breakpoint...\n")?;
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
            send_output(state, out, "stdout", "debuggee: finished with answer=42\n")?;
            send_event(state, out, "exited", json!({ "exitCode": 0 }))?;
            send_event(state, out, "terminated", json!({}))?;
        }

        "next" | "stepIn" | "stepOut" => {
            state.current_line += 1;
            send_response(state, out, request_seq, &command, None)?;
            send_stopped(state, out, "step")?;
        }

        "pause" => {
            send_response(state, out, request_seq, "pause", None)?;
            if !has_flag("--ignore-pause") {
                send_stopped(state, out, "pause")?;
            }
        }

        "threads" => {
            send_response(
                state,
                out,
                request_seq,
                "threads",
                Some(
                    json!({ "threads": [{ "id": 1, "name": "main" }, { "id": 2, "name": "worker-1" }] }),
                ),
            )?;
        }

        "stackTrace" => {
            let mut top = json!({
                "id": TOP_FRAME_ID, "name": "compute_target",
                "source": { "name": "main.rs", "path": state.active_source },
                "line": state.current_line, "column": 5,
            });
            let mut bottom = json!({
                "id": TOP_FRAME_ID + 1, "name": "main",
                "source": { "name": "main.rs", "path": state.active_source },
                "line": 3, "column": 5,
            });
            if !has_flag("--no-ip-ref") {
                if let Some(obj) = top.as_object_mut() {
                    obj.insert("instructionPointerReference".to_owned(), json!("0x401000"));
                }
                if let Some(obj) = bottom.as_object_mut() {
                    obj.insert("instructionPointerReference".to_owned(), json!("0x401040"));
                }
            }
            let body = json!({ "stackFrames": [top, bottom], "totalFrames": 2 });
            send_response(state, out, request_seq, "stackTrace", Some(body))?;
        }

        "scopes" if args.get("frameId").and_then(Value::as_u64) != Some(TOP_FRAME_ID) => {
            send_refusal(state, out, request_seq, &command, "no such frame")?;
        }

        "scopes" => {
            let body = json!({
                "scopes": [
                    { "name": "Locals", "variablesReference": 200, "expensive": false, "presentationHint": "locals" },
                    { "name": "Arguments", "variablesReference": 201, "expensive": false, "presentationHint": "arguments" }
                ]
            });
            send_response(state, out, request_seq, "scopes", Some(body))?;
        }

        "variables" => {
            let vref = args
                .get("variablesReference")
                .and_then(Value::as_u64)
                .unwrap_or(200);
            let vars = if vref == 201 {
                json!([{ "name": "seed", "value": "7", "type": "i32", "variablesReference": 0 }])
            } else {
                json!([
                    { "name": "counter", "value": "42", "type": "i32", "variablesReference": 0, "memoryReference": "0x7fff0000" },
                    { "name": "tag", "value": "\"oms-dap\"", "type": "&str", "variablesReference": 0 }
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
                let chunk = "0123456789abcdef".repeat(16);
                for _ in 0..10 {
                    send_output(state, out, "stdout", &chunk)?;
                }
            }

            if expr == "emit_color_output" {
                for chunk in ["\x1b[32mpassed\x1b[", "0m\n"] {
                    send_output(state, out, "stdout", chunk)?;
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
            let encoded = if let Some(stored) = state.memory.get(mem_ref) {
                let count = args
                    .get("count")
                    .and_then(Value::as_u64)
                    .and_then(|val| usize::try_from(val).ok())
                    .unwrap_or(stored.len());
                let slice = stored.get(..stored.len().min(count)).unwrap_or_default();
                base64::engine::general_purpose::STANDARD.encode(slice)
            } else {
                // Base64 for "OMS_DAP!" = "T01TX0RBQCE="
                "T01TX0RBQCE=".to_owned()
            };
            send_response(
                state,
                out,
                request_seq,
                "readMemory",
                Some(json!({
                    "address": mem_ref,
                    "unreadableBytes": 0,
                    "data": encoded
                })),
            )?;
        }

        "writeMemory" => {
            let mem_ref = args
                .get("memoryReference")
                .and_then(Value::as_str)
                .unwrap_or("0x7fff0000")
                .to_owned();
            let raw_b64 = args.get("data").and_then(Value::as_str).unwrap_or("");
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw_b64) else {
                return send_refusal(state, out, request_seq, &command, "invalid base64 payload");
            };
            let written = bytes.len();
            let offset = args.get("offset").and_then(Value::as_i64);
            state.memory.insert(mem_ref, bytes);
            let mut body = json!({ "bytesWritten": written });
            if let Some(off) = offset {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("offset".to_owned(), json!(off));
                }
            }
            send_response(state, out, request_seq, "writeMemory", Some(body))?;
        }

        "echoCustom" => {
            send_response(
                state,
                out,
                request_seq,
                "echoCustom",
                Some(json!({
                    "echoed": args,
                    "connectionId": state.connection_id,
                })),
            )?;
        }

        "oversizeCustom" => {
            send_response(
                state,
                out,
                request_seq,
                "oversizeCustom",
                Some(json!({
                    "blob": "A".repeat(300_000),
                })),
            )?;
        }

        "triggerStartDebugging" => {
            let child_req_seq = state.alloc_seq();
            let req_kind = args
                .get("request")
                .and_then(Value::as_str)
                .unwrap_or("attach");
            let configuration = args
                .get("configuration")
                .cloned()
                .unwrap_or_else(|| json!({ "name": "mock-child" }));
            let reverse_payload = json!({
                "seq": child_req_seq,
                "type": "request",
                "command": "startDebugging",
                "arguments": {
                    "request": req_kind,
                    "configuration": configuration,
                }
            });
            write_frame(out, &reverse_payload)?;

            // Wait for the client's response to our reverse `startDebugging` request.
            let mut accepted = false;
            let mut resp_message: Option<String> = None;
            while let Some(incoming) = read_frame(reader)? {
                if incoming.get("type").and_then(Value::as_str) == Some("response")
                    && incoming.get("request_seq").and_then(Value::as_u64) == Some(child_req_seq)
                {
                    accepted = incoming
                        .get("success")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    resp_message = incoming
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    break;
                }
            }
            send_response(
                state,
                out,
                request_seq,
                "triggerStartDebugging",
                Some(json!({
                    "accepted": accepted,
                    "message": resp_message,
                })),
            )?;
        }

        "probeUnixSocketConnect" => {
            #[cfg(unix)]
            {
                let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                let body = match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => json!({ "connected": true }),
                    Err(error) => json!({
                        "connected": false,
                        "errorKind": format!("{:?}", error.kind()),
                        "rawOsError": error.raw_os_error(),
                    }),
                };
                send_response(
                    state,
                    out,
                    request_seq,
                    "probeUnixSocketConnect",
                    Some(body),
                )?;
            }
            #[cfg(not(unix))]
            {
                send_refusal(
                    state,
                    out,
                    request_seq,
                    &command,
                    "unix sockets unsupported",
                )?;
            }
        }

        "loadedSources" => {
            let body = json!({ "sources": [{ "name": "main.rs", "path": state.active_source }] });
            send_response(state, out, request_seq, "loadedSources", Some(body))?;
        }

        "modules" => {
            let body = json!({
                "modules": [{
                    "id": 1, "name": "app", "path": state.program,
                    "symbolStatus": "Symbols loaded.", "addressRange": "0x400000-0x405000"
                }]
            });
            send_response(state, out, request_seq, "modules", Some(body))?;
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

fn has_flag(flag: &str) -> bool {
    std::env::args().any(|arg| arg == flag)
}

fn flag_value(flag: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    let prefix = format!("{flag}=");
    while let Some(arg) = args.next() {
        if arg == flag {
            return args.next();
        }
        if let Some(rest) = arg.strip_prefix(&prefix) {
            return Some(rest.to_owned());
        }
    }
    None
}

/// Do nothing until somebody kills the adapter, also after its input was closed.
fn live_on() -> ! {
    loop {
        std::thread::park();
    }
}

fn serve_connection<R: io::Read, W: Write>(reader: R, mut writer: W) {
    let conn_id = CONNECTION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut state = MockAdapterState::new(conn_id);
    let mut buffered = BufReader::new(reader);

    while !state.should_exit {
        match read_frame(&mut buffered) {
            Ok(Some(msg)) => {
                if handle_request(&mut state, &msg, &mut buffered, &mut writer).is_err() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}

fn run_tcp_server(port: u16) -> io::Result<()> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    let actual_port = listener.local_addr()?.port();
    println!("Debug server listening at 127.0.0.1:{actual_port}");
    io::stdout().flush()?;

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            break;
        };
        let Ok(writer) = stream.try_clone() else {
            continue;
        };
        std::thread::spawn(move || {
            serve_connection(stream, writer);
        });
    }
    Ok(())
}

#[cfg(unix)]
fn run_unix_server(socket_path: &str) -> io::Result<()> {
    use std::os::unix::net::UnixListener;

    drop(std::fs::remove_file(socket_path));
    if let Some(target) = flag_value("--symlink-unix-socket") {
        std::os::unix::fs::symlink(target, socket_path)?;
        live_on();
    }
    let listener = UnixListener::bind(socket_path)?;
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            break;
        };
        let Ok(writer) = stream.try_clone() else {
            continue;
        };
        std::thread::spawn(move || serve_connection(stream, writer));
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Some(delay_ms) = flag_value("--exit-after-ms").and_then(|raw| raw.parse::<u64>().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        return std::process::ExitCode::from(1);
    }
    if has_flag("--read-nothing") {
        live_on();
    }
    if let Some(raw_port) = flag_value("--tcp-port").or_else(|| flag_value("--port")) {
        return match run_tcp_server(raw_port.parse::<u16>().unwrap_or(0)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::from(1),
        };
    }
    #[cfg(unix)]
    if let Some(path) = flag_value("--listen")
        .and_then(|raw| raw.strip_prefix("unix:").map(str::to_owned))
        .or_else(|| flag_value("--unix-socket"))
    {
        return match run_unix_server(&path) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::from(1),
        };
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_connection(stdin.lock(), stdout.lock());
    std::process::ExitCode::SUCCESS
}
