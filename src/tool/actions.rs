//! Carries out each action of the debug tool and renders its result.

use std::{sync::Arc, time::Duration};

use base64::Engine as _;
use oms_contracts::{SessionId, ToolOutput};
use oms_sdk::SdkError;
use serde_json::json;

use super::{
    DapToolConfig, DebugAdapter,
    input::DapToolInput,
    render::{build_dap_output, format_continue_outcome, format_summary_lines},
};
use crate::{
    error::DapError,
    policy::{DapAdapterPrincipal, DebugAction, DebugActionClassification},
    session::{AdapterRuntime, DapAttachRequest, DapLaunchRequest, DapSessionManager},
    types::{DapEvaluateContext, DapSessionStatus},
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

                let snapshot = mgr
                    .launch(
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
                            accepts_directory_program: self.accepts_directory_program,
                            principal: principal_opt,
                            runtime: Some(AdapterRuntime {
                                execution_mode: adapter.execution_mode,
                                env: adapter.env,
                            }),
                        },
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

                let snapshot = mgr
                    .attach(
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
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`set_breakpoint` requires `file` and `line`".to_owned(),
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
                let file = input.file.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` and `line`".to_owned(),
                    )
                })?;
                let line = input.line.ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`remove_breakpoint` requires `file` and `line`".to_owned(),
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
                let text = format!("Set {} instruction breakpoint(s).", breakpoints.len());
                Ok(build_dap_output(
                    &text,
                    &classification,
                    json!({
                        "snapshot": snapshot,
                        "instructionBreakpoints": breakpoints,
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
                let mem_ref = input.memory_reference.as_deref().ok_or_else(|| {
                    DapError::InvalidArgument(
                        "`disassemble` requires `memory_reference`".to_owned(),
                    )
                })?;
                let count = input.instruction_count.unwrap_or(16);
                let (snapshot, instructions) = mgr
                    .disassemble(
                        caller,
                        dap_sid,
                        mem_ref,
                        count,
                        input.offset,
                        input.instruction_offset,
                        input.resolve_symbols,
                    )
                    .await?;
                let mut lines = vec!["Disassembly:".to_owned()];
                for ins in &instructions {
                    lines.push(format!("{}  {}", ins.address, ins.instruction));
                }
                Ok(build_dap_output(
                    &lines.join("\n"),
                    &classification,
                    json!({
                        "snapshot": snapshot,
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
                let decoded_len = mem
                    .data
                    .as_deref()
                    .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                    .map_or(0, |bytes| bytes.len());
                let text = format!(
                    "Memory at {}: {} readable byte(s)",
                    mem.address, decoded_len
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
                            format!(
                                "{}: {} (adapter={})",
                                summary.session_id,
                                summary.status.as_str(),
                                summary.adapter
                            )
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

            DebugAction::WriteMemory | DebugAction::CustomRequest => {
                // Handled explicitly if adapter supports custom/write_memory requests; reject missing args cleanly.
                let _ = (input.data, input.command, input.arguments);
                Err(SdkError::InvalidArgument(format!(
                    "action `{}` requires explicit adapter capability negotiation",
                    input.action.as_str()
                )))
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
