//! Carries out each action of the debug tool and renders its result.

use std::{sync::Arc, time::Duration};

use oms_contracts::{SessionId, ToolOutput};
use oms_sdk::SdkError;
use serde_json::json;

use super::{
    DapToolConfig, DebugAdapter,
    input::DapToolInput,
    render::{
        build_dap_output, format_continue_outcome, format_custom_response,
        format_data_breakpoint_info, format_data_breakpoints, format_disassembly,
        format_function_breakpoints, format_instruction_breakpoints, format_summary_lines,
    },
};
use crate::{
    error::DapError,
    policy::{DapAdapterPrincipal, DebugAction, DebugActionClassification},
    session::{AdapterRuntime, DapAttachRequest, DapLaunchRequest, DapSessionManager},
    types::{DapEvaluateContext, DapSessionStatus, format_memory_hex_ascii},
};

/// Pre-resolved and authorized adapter + principal pair for `launch` and `attach`.
pub(super) struct AuthorizedAdapterLaunch {
    pub(super) adapter: DebugAdapter,
    pub(super) principal: Arc<DapAdapterPrincipal>,
}

impl DapToolConfig {
    /// Run a call that was authorized. `dap_sid` is the debug session that it may reach, and
    /// `launch_target` the pre-resolved adapter and attenuated principal for `launch`/`attach`.
    pub(super) async fn run_action(
        &self,
        mgr: &DapSessionManager,
        caller: SessionId,
        dap_sid: Option<&str>,
        input: DapToolInput,
        classification: DebugActionClassification,
        launch_target: Option<AuthorizedAdapterLaunch>,
    ) -> Result<ToolOutput, SdkError> {
        let wait_timeout = input
            .timeout_ms
            .map_or(self.request_timeout, |ms| Duration::from_millis(ms.max(1)));

        match input.action {
            DebugAction::Launch => {
                let program = input.program.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`program` is required for `launch`".to_owned())
                })?;
                let (adapter, principal_opt) = match launch_target {
                    Some(target) => (target.adapter, Some(target.principal)),
                    None => (self.adapter_to_start(&input)?, None),
                };
                let transport = self.transport_for_adapter(&adapter.name);
                let accepts_dir = self.accepts_directory_program
                    || self
                        .adapter_registry
                        .get(&adapter.name)
                        .is_some_and(|spec| spec.accepts_directory_program);

                let snapshot = mgr
                    .launch_with_transport(
                        caller,
                        DapLaunchRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name: adapter.name,
                            adapter_program: adapter.program,
                            adapter_args: adapter.args,
                            program: program.to_owned(),
                            program_args: input.args.unwrap_or_default(),
                            cwd: input.cwd,
                            stop_on_entry: input.stop_on_entry.unwrap_or(false),
                            accepts_directory_program: accepts_dir,
                            principal: principal_opt,
                            runtime: Some(AdapterRuntime {
                                execution_mode: adapter.execution_mode,
                                env: adapter.env,
                            }),
                        },
                        transport,
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Attach => {
                let (adapter, principal_opt) = match launch_target {
                    Some(target) => (target.adapter, Some(target.principal)),
                    None => (self.adapter_to_start(&input)?, None),
                };
                let transport = self.transport_for_adapter(&adapter.name);

                let snapshot = mgr
                    .attach_with_transport(
                        caller,
                        DapAttachRequest {
                            dap_session_id: input.session_id.clone(),
                            adapter_name: adapter.name,
                            adapter_program: adapter.program,
                            adapter_args: adapter.args,
                            pid: input.pid,
                            host: input.host,
                            port: input.port,
                            cwd: input.cwd,
                            principal: principal_opt,
                            runtime: Some(AdapterRuntime {
                                execution_mode: adapter.execution_mode,
                                env: adapter.env,
                            }),
                        },
                        transport,
                    )
                    .await?;

                let text = format_summary_lines(&snapshot).join("\n");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::SetBreakpoint => {
                if let Some(function_name) = input.function {
                    let (snapshot, breakpoints) = mgr
                        .set_function_breakpoint(
                            caller,
                            dap_sid,
                            function_name,
                            input.condition,
                            input.hit_condition,
                        )
                        .await?;
                    let text = format_function_breakpoints(&breakpoints);
                    return Ok(build_dap_output(
                        &text,
                        &classification,
                        json!({
                            "snapshot": snapshot,
                            "functionBreakpoints": breakpoints,
                        }),
                    ));
                }
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` + `line`, or `function`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` + `line`, or `function`".to_owned(),
                    )
                })?;
                let (snapshot, source_path, breakpoints) = mgr
                    .set_breakpoint(
                        caller,
                        dap_sid,
                        file,
                        line,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let lines: Vec<String> =
                    std::iter::once(format!("Breakpoints for {}:", source_path.display()))
                        .chain(breakpoints.iter().map(|bp| {
                            format!(
                                "- line {}: {}",
                                bp.line,
                                if bp.verified { "verified" } else { "pending" }
                            )
                        }))
                        .collect();
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "breakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::RemoveBreakpoint => {
                if let Some(function_name) = input.function {
                    let (snapshot, breakpoints) = mgr
                        .remove_function_breakpoint(caller, dap_sid, &function_name)
                        .await?;
                    let text = format_function_breakpoints(&breakpoints);
                    return Ok(build_dap_output(
                        &text,
                        &classification,
                        json!({
                            "snapshot": snapshot,
                            "functionBreakpoints": breakpoints,
                        }),
                    ));
                }
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` + `line`, or `function`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` + `line`, or `function`".to_owned(),
                    )
                })?;
                let (snapshot, source_path, breakpoints) =
                    mgr.remove_breakpoint(caller, dap_sid, file, line).await?;
                let text = format!(
                    "Breakpoints remaining for {}: {}",
                    source_path.display(),
                    breakpoints.len()
                );
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "breakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::SetFunctionBreakpoint => {
                let function_name = input.function.or(input.name).ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_function_breakpoint` requires `function`".to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) = mgr
                    .set_function_breakpoint(
                        caller,
                        dap_sid,
                        function_name,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let text = format_function_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "functionBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::RemoveFunctionBreakpoint => {
                let function_name = input.function.or(input.name).ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_function_breakpoint` requires `function`".to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) = mgr
                    .remove_function_breakpoint(caller, dap_sid, &function_name)
                    .await?;
                let text = format_function_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "functionBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::SetInstructionBreakpoint => {
                let iref = input.instruction_reference.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_instruction_breakpoint` requires `instruction_reference`".to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) = mgr
                    .set_instruction_breakpoint(
                        caller,
                        dap_sid,
                        iref,
                        input.offset,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let text = format_instruction_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "instructionBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::RemoveInstructionBreakpoint => {
                let iref = input.instruction_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_instruction_breakpoint` requires `instruction_reference`"
                            .to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) = mgr
                    .remove_instruction_breakpoint(caller, dap_sid, iref, input.offset)
                    .await?;
                let text = format_instruction_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "instructionBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::DataBreakpointInfo => {
                let name = input.name.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`data_breakpoint_info` requires `name`".to_owned())
                })?;
                let (snapshot, info) = mgr
                    .data_breakpoint_info(
                        caller,
                        dap_sid,
                        name,
                        input.variable_ref.or(input.scope_id),
                        input.frame_id,
                    )
                    .await?;
                let text = format_data_breakpoint_info(&info);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "dataBreakpointInfo": info,
                    }),
                ))
            }

            DebugAction::SetDataBreakpoint => {
                let data_id = input.data_id.ok_or_else(|| {
                    DapError::InvalidArgument("`set_data_breakpoint` requires `data_id`".to_owned())
                })?;
                let (snapshot, breakpoints) = mgr
                    .set_data_breakpoint(
                        caller,
                        dap_sid,
                        data_id,
                        input.access_type,
                        input.condition,
                        input.hit_condition,
                    )
                    .await?;
                let text = format_data_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "dataBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::RemoveDataBreakpoint => {
                let data_id = input.data_id.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_data_breakpoint` requires `data_id`".to_owned(),
                    )
                })?;
                let (snapshot, breakpoints) =
                    mgr.remove_data_breakpoint(caller, dap_sid, data_id).await?;
                let text = format_data_breakpoints(&breakpoints);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "dataBreakpoints": breakpoints,
                    }),
                ))
            }

            DebugAction::Continue => {
                let outcome = mgr
                    .continue_exec(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Continue");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepOver => {
                let outcome = mgr
                    .step_over(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step over");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepIn => {
                let outcome = mgr
                    .step_in(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step in");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::StepOut => {
                let outcome = mgr
                    .step_out(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let text = format_continue_outcome(&outcome, "Step out");
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": outcome.snapshot,
                        "state": outcome.state,
                        "timedOut": outcome.timed_out,
                    }),
                ))
            }

            DebugAction::Pause => {
                let snapshot = mgr
                    .pause(caller, dap_sid, input.thread_id, wait_timeout)
                    .await?;
                let mut lines = format_summary_lines(&snapshot);
                lines.push(
                    match snapshot.status {
                        DapSessionStatus::Stopped => "Program paused.",
                        DapSessionStatus::Terminated => "Program terminated.",
                        _ => "The program did not pause before the timeout.",
                    }
                    .to_owned(),
                );
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Threads => {
                let (snapshot, threads) = mgr.threads(caller, dap_sid).await?;
                let mut lines = vec!["Threads:".to_owned()];
                if threads.is_empty() {
                    lines.push("(none)".to_owned());
                } else {
                    for thread in &threads {
                        lines.push(format!("- {}: {}", thread.id, thread.name));
                    }
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "threads": threads,
                    }),
                ))
            }

            DebugAction::StackTrace => {
                let (snapshot, frames) = mgr
                    .stack_trace(caller, dap_sid, input.thread_id, input.levels)
                    .await?;
                let mut lines = vec!["Stack trace:".to_owned()];
                if frames.is_empty() {
                    lines.push("(empty)".to_owned());
                } else {
                    for frame in &frames {
                        let loc = frame
                            .source
                            .as_ref()
                            .and_then(|source| source.path.as_deref().or(source.name.as_deref()))
                            .unwrap_or("<unknown>");
                        lines.push(format!(
                            "- #{} {} @ {}:{}:{}",
                            frame.id, frame.name, loc, frame.line, frame.column
                        ));
                    }
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "stackFrames": frames,
                    }),
                ))
            }

            DebugAction::Scopes => {
                let frame_id = match input.frame_id {
                    Some(frame_id) => frame_id,
                    None => top_frame_id(mgr, caller, dap_sid, input.thread_id).await?,
                };
                let (snapshot, scopes) = mgr.scopes(caller, dap_sid, frame_id).await?;
                let mut lines = vec!["Scopes:".to_owned()];
                for scope in &scopes {
                    lines.push(format!(
                        "- {}: ref={}, expensive={}",
                        scope.name, scope.variables_reference, scope.expensive
                    ));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "scopes": scopes,
                    }),
                ))
            }

            DebugAction::Variables => {
                let var_ref = input.variable_ref.or(input.scope_id).ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`variables` requires `variable_ref` or `scope_id`".to_owned(),
                    )
                })?;
                let (snapshot, variables) = mgr.variables(caller, dap_sid, var_ref).await?;
                let mut lines = vec!["Variables:".to_owned()];
                for variable in &variables {
                    lines.push(format!(
                        "- {} = {}{}",
                        variable.name,
                        variable.value,
                        variable
                            .r#type
                            .as_ref()
                            .map_or_default(|ty| format!(" ({ty})"))
                    ));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "variables": variables,
                    }),
                ))
            }

            DebugAction::Evaluate => {
                let expr = input.expression.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`evaluate` requires `expression`".to_owned())
                })?;
                let ctx_mode = classification
                    .evaluate_context
                    .unwrap_or(DapEvaluateContext::Repl);
                let (snapshot, evaluation) = mgr
                    .evaluate(caller, dap_sid, expr, ctx_mode, input.frame_id)
                    .await?;
                let mut lines = vec![format!("Result: {}", evaluation.result)];
                if let Some(ref ty) = evaluation.r#type {
                    lines.push(format!("Type: {ty}"));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "context": ctx_mode.as_str(),
                        "evaluation": evaluation,
                    }),
                ))
            }

            DebugAction::Disassemble => {
                let count = input.instruction_count.unwrap_or(16);
                let (snapshot, resolved_ref, instructions) = mgr
                    .disassemble_with_ip_fallback(
                        caller,
                        dap_sid,
                        input.memory_reference.as_deref(),
                        input.thread_id,
                        input.frame_id,
                        count,
                        input.offset,
                        input.instruction_offset,
                        input.resolve_symbols,
                    )
                    .await?;
                let text = format_disassembly(&instructions);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "memoryReference": resolved_ref,
                        "disassembly": instructions,
                    }),
                ))
            }

            DebugAction::ReadMemory => {
                let mem_ref = input.memory_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`read_memory` requires `memory_reference`".to_owned(),
                    )
                })?;
                let count = input.count.ok_or_else(|| {
                    DapError::InvalidArgument("`read_memory` requires `count`".to_owned())
                })?;
                let (snapshot, mem) = mgr
                    .read_memory(caller, dap_sid, mem_ref, count, input.offset)
                    .await?;
                let text = format_memory_hex_ascii(
                    &mem.address,
                    mem.data.as_deref(),
                    mem.unreadable_bytes,
                );
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "memoryAddress": mem.address,
                        "memoryData": mem.data,
                        "unreadableBytes": mem.unreadable_bytes,
                    }),
                ))
            }

            DebugAction::WriteMemory => {
                let mem_ref = input.memory_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`write_memory` requires `memory_reference`".to_owned(),
                    )
                })?;
                let raw_data = input.data.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`write_memory` requires `data`".to_owned())
                })?;
                let (snapshot, response, requested_bytes) = mgr
                    .write_memory(
                        caller,
                        dap_sid,
                        mem_ref,
                        raw_data,
                        input.offset,
                        input.allow_partial,
                    )
                    .await?;
                let mut lines = vec!["Memory write completed.".to_owned()];
                if let Some(bytes_written) = response.bytes_written {
                    lines.push(format!("Bytes written: {bytes_written}"));
                }
                if let Some(offset) = response.offset {
                    lines.push(format!("Offset: {offset}"));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "bytesWritten": response.bytes_written,
                        "bytesRequested": requested_bytes,
                        "offset": response.offset,
                    }),
                ))
            }

            DebugAction::CustomRequest => {
                let command = input.command.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument("`custom_request` requires `command`".to_owned())
                })?;
                let (snapshot, body) = mgr
                    .custom_request(caller, dap_sid, command, input.arguments)
                    .await?;
                let text = format_custom_response(command, &body);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "command": command,
                        "customBody": body,
                    }),
                ))
            }

            DebugAction::LoadedSources => {
                let (snapshot, sources) = mgr.loaded_sources(caller, dap_sid).await?;
                let mut lines = vec!["Loaded sources:".to_owned()];
                for source in &sources {
                    lines.push(format!(
                        "- {}",
                        source
                            .path
                            .as_deref()
                            .or(source.name.as_deref())
                            .unwrap_or("<unknown>")
                    ));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "sources": sources,
                    }),
                ))
            }

            DebugAction::Modules => {
                let (snapshot, modules) = mgr
                    .modules(caller, dap_sid, input.start_module, input.module_count)
                    .await?;
                let mut lines = vec!["Modules:".to_owned()];
                for module in &modules {
                    lines.push(format!("- {}: {}", module.id, module.name));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "modules": modules,
                    }),
                ))
            }

            DebugAction::Output => {
                let (snapshot, output, truncated) = mgr.output(caller, dap_sid).await?;
                let text = if output.is_empty() {
                    "(no output captured)".to_owned()
                } else {
                    output.clone()
                };
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "output": output,
                        "truncated": truncated,
                    }),
                ))
            }

            DebugAction::Sessions => {
                let sessions = mgr.list_sessions(caller).await;
                let text = if sessions.is_empty() {
                    "No debug sessions.".to_owned()
                } else {
                    sessions
                        .iter()
                        .map(|summary| {
                            let mut line = format!(
                                "{}: {} (adapter={})",
                                summary.session_id,
                                summary.status.as_str(),
                                summary.adapter
                            );
                            if let Some(ref parent) = summary.parent_session_id {
                                line.push_str(", parent=");
                                line.push_str(parent);
                            }
                            if !summary.child_session_ids.is_empty() {
                                line.push_str(", children=");
                                line.push_str(&summary.child_session_ids.len().to_string());
                            }
                            line
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "sessions": sessions }),
                ))
            }

            DebugAction::Disconnect => {
                let snapshot = mgr.leave(caller, dap_sid).await?;
                let text = format!("Disconnected debug session `{}`.", snapshot.session_id);
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }

            DebugAction::Terminate => {
                let snapshot = mgr.terminate(caller, dap_sid).await?;
                let text = match snapshot {
                    Some(ref summary) => {
                        format!("Terminated debug session `{}`.", summary.session_id)
                    }
                    None => "No debug session to terminate.".to_owned(),
                };
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({ "snapshot": snapshot }),
                ))
            }
        }
    }
}

async fn top_frame_id(
    mgr: &DapSessionManager,
    caller: SessionId,
    dap_sid: Option<&str>,
    thread_id: Option<u64>,
) -> Result<u64, DapError> {
    let (_, frames) = mgr.stack_trace(caller, dap_sid, thread_id, Some(1)).await?;
    frames.first().map(|frame| frame.id).ok_or_else(|| {
        DapError::InvalidArgument("the thread has no stack frame, so pass `frame_id`".to_owned())
    })
}
