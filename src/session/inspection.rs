//! Queries and memory/custom requests of a debug session: threads, stack, variables, memory
//! read/write, disassembly (with IP fallback), modules, loaded sources, custom requests, and
//! program output.

use oms_contracts::SessionId;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::DapSessionManager;
use crate::{
    error::DapError,
    types::{
        DapDisassembledInstruction, DapEvaluateContext, DapEvaluateResponse, DapModule,
        DapReadMemoryResponse, DapScope, DapSessionSummary, DapSource, DapStackFrame, DapThread,
        DapVariable, DapWriteMemoryResponse, MAX_CUSTOM_REQUEST_ARGS_BYTES,
        MAX_CUSTOM_REQUEST_COMMAND_LEN, MAX_CUSTOM_RESPONSE_BYTES, MAX_WRITE_MEMORY_BYTES,
        normalize_write_memory_payload,
    },
};

/// Standard DAP lifecycle, breakpoint, memory, execution, and reverse-request commands mediated
/// by dedicated security-checked [`DapSessionManager`] methods.
///
/// Rejected fail-closed by [`DapSessionManager::custom_request`] so callers holding only
/// `DEBUG_CONTROL_HANDLE` (`ApprovalSeverity::High`) cannot bypass `ApprovalSeverity::Critical`,
/// `DAP_ADAPTER_PROGRAM_HANDLE`, `DapWorkspaceRoot` containment, `MAX_BREAKPOINTS_PER_SESSION`,
/// `normalize_write_memory_payload`, or session lifecycle invariants.
const RESERVED_DAP_COMMANDS: &[&str] = &[
    // Lifecycle & session setup/teardown
    "initialize",
    "configurationDone",
    "launch",
    "attach",
    "restart",
    "disconnect",
    "terminate",
    "terminateThreads",
    "cancel",
    // Breakpoint state & workspace containment
    "setBreakpoints",
    "setFunctionBreakpoints",
    "setInstructionBreakpoints",
    "setExceptionBreakpoints",
    "dataBreakpointInfo",
    "setDataBreakpoints",
    // Memory, variable, and execution mutations
    "writeMemory",
    "setVariable",
    "setExpression",
    "evaluate",
    "continue",
    "next",
    "stepIn",
    "stepOut",
    "stepBack",
    "reverseContinue",
    "restartFrame",
    "goto",
    "pause",
    // Reverse requests (must never be initiated via custom_request)
    "runInTerminal",
    "startDebugging",
];

fn is_reserved_dap_command(command: &str) -> bool {
    RESERVED_DAP_COMMANDS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(command))
}

impl DapSessionManager {
    /// Read-only `threads` inspection.
    pub async fn threads(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<(DapSessionSummary, Vec<DapThread>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess.client.send_request("threads", None, None).await?;
        let threads: Vec<DapThread> = take_list(body, "threads")?;
        Ok((sess.summary().await, threads))
    }

    /// Read-only `stack_trace` (`stackTrace`) inspection. Caches the top frame's
    /// `instructionPointerReference` so `disassemble` can resolve it automatically when omitted.
    pub async fn stack_trace(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        levels: Option<u32>,
    ) -> Result<(DapSessionSummary, Vec<DapStackFrame>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let tid = match thread_id {
            Some(requested) => requested,
            None => {
                sess.client
                    .with_runtime(|rt| rt.thread_id.unwrap_or(1))
                    .await
            }
        };
        let body = sess
            .client
            .send_request(
                "stackTrace",
                Some(json!({
                    "threadId": tid,
                    "startFrame": 0,
                    "levels": levels.unwrap_or(20),
                })),
                None,
            )
            .await?;
        let frames: Vec<DapStackFrame> = take_list(body, "stackFrames")?;
        if let Some(top_frame) = frames.first() {
            let frame_id = top_frame.id;
            let ip_reference = top_frame.instruction_pointer_reference.clone();
            sess.client
                .update_runtime(|rt| rt.set_top_frame(frame_id, ip_reference))
                .await;
        }
        Ok((sess.summary().await, frames))
    }

    /// Read-only `scopes` inspection.
    pub async fn scopes(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        frame_id: u64,
    ) -> Result<(DapSessionSummary, Vec<DapScope>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request("scopes", Some(json!({ "frameId": frame_id })), None)
            .await?;
        let scopes: Vec<DapScope> = take_list(body, "scopes")?;
        Ok((sess.summary().await, scopes))
    }

    /// Read-only `variables` inspection.
    pub async fn variables(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        variables_reference: u64,
    ) -> Result<(DapSessionSummary, Vec<DapVariable>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request(
                "variables",
                Some(json!({ "variablesReference": variables_reference })),
                None,
            )
            .await?;
        let vars: Vec<DapVariable> = take_list(body, "variables")?;
        Ok((sess.summary().await, vars))
    }

    /// Evaluate an expression in `watch` / `hover` (read-only) or `repl` (exec) context.
    pub async fn evaluate(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        expression: &str,
        context: DapEvaluateContext,
        frame_id: Option<u64>,
    ) -> Result<(DapSessionSummary, DapEvaluateResponse), DapError> {
        if expression.trim().is_empty() {
            return Err(DapError::InvalidArgument(
                "evaluate `expression` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request(
                "evaluate",
                Some(json!({
                    "expression": expression,
                    "context": context.as_str(),
                    "frameId": frame_id,
                })),
                None,
            )
            .await?;
        let eval: DapEvaluateResponse = serde_json::from_value(body).map_err(|error| {
            DapError::Protocol(format!("invalid DAP evaluate response: {error}"))
        })?;
        Ok((sess.summary().await, eval))
    }

    /// Resolve a disassembly `memoryReference`, falling back to the current stopped frame's
    /// `instructionPointerReference` when `memory_reference` is omitted.
    pub async fn resolve_disassembly_reference(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        memory_reference: Option<&str>,
        thread_id: Option<u64>,
        frame_id: Option<u64>,
    ) -> Result<String, DapError> {
        if let Some(explicit) = memory_reference
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            return Ok(explicit.to_owned());
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        if thread_id.is_none() && frame_id.is_none() {
            if let Some(cached_ip) = sess
                .client
                .with_runtime(|rt| rt.instruction_pointer_reference.clone())
                .await
                .filter(|val| !val.trim().is_empty())
            {
                return Ok(cached_ip);
            }
        }
        let levels = if frame_id.is_some() { 64 } else { 1 };
        let (_, frames) = self
            .stack_trace(caller, Some(&sess.dap_session_id), thread_id, Some(levels))
            .await?;
        let target_frame = match frame_id {
            Some(wanted_id) => frames.iter().find(|frame| frame.id == wanted_id),
            None => frames.first(),
        };
        target_frame
            .and_then(|frame| frame.instruction_pointer_reference.as_deref())
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                DapError::InvalidArgument(
                    "disassemble requires `memory_reference` unless the current frame provides `instructionPointerReference`"
                        .to_owned(),
                )
            })
    }

    /// Read-only `disassemble` inspection.
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature mirroring the DAP `disassemble` arguments"
    )]
    pub async fn disassemble(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        memory_reference: &str,
        instruction_count: u32,
        offset: Option<i64>,
        instruction_offset: Option<i64>,
        resolve_symbols: Option<bool>,
    ) -> Result<(DapSessionSummary, Vec<DapDisassembledInstruction>), DapError> {
        if instruction_count == 0 {
            return Err(DapError::InvalidArgument(
                "disassemble `instruction_count` must be >= 1".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_disassemble_request {
            return Err(DapError::AdapterCommandFailed {
                command: "disassemble".to_owned(),
                message: "current adapter does not advertise `supportsDisassembleRequest`"
                    .to_owned(),
            });
        }
        let body = sess
            .client
            .send_request(
                "disassemble",
                Some(json!({
                    "memoryReference": memory_reference,
                    "instructionCount": instruction_count,
                    "offset": offset,
                    "instructionOffset": instruction_offset,
                    "resolveSymbols": resolve_symbols.unwrap_or(true),
                })),
                None,
            )
            .await?;
        let instructions: Vec<DapDisassembledInstruction> = take_list(body, "instructions")?;
        Ok((sess.summary().await, instructions))
    }

    /// Read-only `disassemble` inspection with automatic IP fallback when `memory_reference` is
    /// omitted.
    #[expect(
        clippy::too_many_arguments,
        reason = "public convenience helper combining IP fallback with DAP `disassemble` parameters"
    )]
    pub async fn disassemble_with_ip_fallback(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        memory_reference: Option<&str>,
        thread_id: Option<u64>,
        frame_id: Option<u64>,
        instruction_count: u32,
        offset: Option<i64>,
        instruction_offset: Option<i64>,
        resolve_symbols: Option<bool>,
    ) -> Result<(DapSessionSummary, String, Vec<DapDisassembledInstruction>), DapError> {
        let resolved_ref = self
            .resolve_disassembly_reference(
                caller,
                dap_session_id,
                memory_reference,
                thread_id,
                frame_id,
            )
            .await?;
        let (summary, instructions) = self
            .disassemble(
                caller,
                dap_session_id,
                &resolved_ref,
                instruction_count,
                offset,
                instruction_offset,
                resolve_symbols,
            )
            .await?;
        Ok((summary, resolved_ref, instructions))
    }

    /// Read-only `read_memory` (`readMemory`) inspection.
    pub async fn read_memory(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        memory_reference: &str,
        count: u32,
        offset: Option<i64>,
    ) -> Result<(DapSessionSummary, DapReadMemoryResponse), DapError> {
        if memory_reference.trim().is_empty() {
            return Err(DapError::InvalidArgument(
                "read_memory `memory_reference` must not be empty".to_owned(),
            ));
        }
        if count == 0 {
            return Err(DapError::InvalidArgument(
                "read_memory `count` must be >= 1".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_read_memory_request {
            return Err(DapError::AdapterCommandFailed {
                command: "readMemory".to_owned(),
                message: "current adapter does not advertise `supportsReadMemoryRequest`"
                    .to_owned(),
            });
        }
        let body = sess
            .client
            .send_request(
                "readMemory",
                Some(json!({
                    "memoryReference": memory_reference,
                    "count": count,
                    "offset": offset,
                })),
                None,
            )
            .await?;
        let mem: DapReadMemoryResponse = serde_json::from_value(body).map_err(|error| {
            DapError::Protocol(format!("invalid DAP readMemory response: {error}"))
        })?;
        Ok((sess.summary().await, mem))
    }

    /// Mutating `write_memory` (`writeMemory`) with validated base64/hex payload and bounded write
    /// size ([`MAX_WRITE_MEMORY_BYTES`]).
    pub async fn write_memory(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        memory_reference: &str,
        raw_data: &str,
        offset: Option<i64>,
        allow_partial: Option<bool>,
    ) -> Result<(DapSessionSummary, DapWriteMemoryResponse, usize), DapError> {
        let mem_ref = memory_reference.trim();
        if mem_ref.is_empty() {
            return Err(DapError::InvalidArgument(
                "write_memory `memory_reference` must not be empty".to_owned(),
            ));
        }
        let (decoded, canonical_base64) =
            normalize_write_memory_payload(raw_data, MAX_WRITE_MEMORY_BYTES)?;
        let decoded_len = decoded.len();

        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_write_memory_request {
            return Err(DapError::AdapterCommandFailed {
                command: "writeMemory".to_owned(),
                message: "current adapter does not advertise `supportsWriteMemoryRequest`"
                    .to_owned(),
            });
        }

        let mut args = serde_json::Map::new();
        args.insert(
            "memoryReference".to_owned(),
            Value::String(mem_ref.to_owned()),
        );
        args.insert("data".to_owned(), Value::String(canonical_base64));
        if let Some(off) = offset {
            args.insert("offset".to_owned(), json!(off));
        }
        if let Some(partial) = allow_partial {
            args.insert("allowPartial".to_owned(), json!(partial));
        }

        let body = sess
            .client
            .send_request("writeMemory", Some(Value::Object(args)), None)
            .await?;
        let response = if body.is_null() {
            DapWriteMemoryResponse::default()
        } else {
            serde_json::from_value(body).map_err(|error| {
                DapError::Protocol(format!("invalid DAP writeMemory response: {error}"))
            })?
        };
        Ok((sess.summary().await, response, decoded_len))
    }

    /// Bounded custom DAP JSON-RPC request/response (`custom_request`).
    pub async fn custom_request(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<(DapSessionSummary, Value), DapError> {
        let trimmed = command.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CUSTOM_REQUEST_COMMAND_LEN {
            return Err(DapError::InvalidArgument(format!(
                "custom_request `command` must be 1..={MAX_CUSTOM_REQUEST_COMMAND_LEN} bytes"
            )));
        }
        if trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(DapError::InvalidArgument(
                "custom_request `command` must not contain whitespace or control characters"
                    .to_owned(),
            ));
        }
        if is_reserved_dap_command(trimmed) {
            return Err(DapError::CapabilityDenied {
                action: "custom_request".to_owned(),
                reason: format!(
                    "DAP command `{trimmed}` is lifecycle/security-controlled and cannot be invoked via `custom_request`; use the dedicated debug action"
                ),
            });
        }

        let validated_args = match arguments {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => {
                let obj = Value::Object(map);
                let serialized_len = serde_json::to_vec(&obj)
                    .map_err(|error| {
                        DapError::InvalidArgument(format!(
                            "failed serializing custom_request arguments: {error}"
                        ))
                    })?
                    .len();
                if serialized_len > MAX_CUSTOM_REQUEST_ARGS_BYTES {
                    return Err(DapError::InvalidArgument(format!(
                        "custom_request `arguments` ({serialized_len} bytes) exceeds maximum allowed size ({MAX_CUSTOM_REQUEST_ARGS_BYTES} bytes)"
                    )));
                }
                Some(obj)
            }
            Some(_) => {
                return Err(DapError::InvalidArgument(
                    "custom_request `arguments` must be a JSON object".to_owned(),
                ));
            }
        };

        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request(trimmed, validated_args, None)
            .await?;

        let response_len = serde_json::to_vec(&body)
            .map_err(|error| {
                DapError::Protocol(format!(
                    "failed serializing custom_request response: {error}"
                ))
            })?
            .len();
        if response_len > MAX_CUSTOM_RESPONSE_BYTES {
            return Err(DapError::FrameTooLarge {
                content_length: response_len as u64,
                max_frame_bytes: MAX_CUSTOM_RESPONSE_BYTES,
            });
        }
        Ok((sess.summary().await, body))
    }

    /// Read-only `loaded_sources` (`loadedSources`) inspection.
    pub async fn loaded_sources(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<(DapSessionSummary, Vec<DapSource>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request("loadedSources", Some(json!({})), None)
            .await?;
        let sources: Vec<DapSource> = take_list(body, "sources")?;
        Ok((sess.summary().await, sources))
    }

    /// Read-only `modules` inspection.
    pub async fn modules(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        start_module: Option<u32>,
        module_count: Option<u32>,
    ) -> Result<(DapSessionSummary, Vec<DapModule>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess
            .client
            .send_request(
                "modules",
                Some(json!({
                    "startModule": start_module.unwrap_or(0),
                    "moduleCount": module_count.unwrap_or(64),
                })),
                None,
            )
            .await?;
        let modules: Vec<DapModule> = take_list(body, "modules")?;
        Ok((sess.summary().await, modules))
    }

    /// Read-only `output`: read the bounded output ring buffer of the debug session.
    pub async fn output(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<(DapSessionSummary, String, bool), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let (text, truncated) = sess
            .client
            .with_runtime(|rt| {
                (
                    rt.output_ring.snapshot_text(),
                    rt.output_ring.is_truncated(),
                )
            })
            .await;
        Ok((sess.summary().await, text, truncated))
    }
}

/// The items in `field` of an answer. An answer without the field has none.
fn take_list<Item: DeserializeOwned>(mut body: Value, field: &str) -> Result<Vec<Item>, DapError> {
    match body.get_mut(field).map(Value::take) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(items) => serde_json::from_value(items).map_err(|error| {
            DapError::Protocol(format!("invalid `{field}` in DAP answer: {error}"))
        }),
    }
}
