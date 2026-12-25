//! Text and JSON of the results. The adapter and the debugged program choose most of it.

use oms_contracts::{ContentBlock, ToolOutput};
use oms_sdk::sanitize_terminal_text;
use serde_json::{Value, json};

use crate::{
    policy::DebugActionClassification,
    types::{
        DapContinueOutcome, DapDataBreakpointInfoResponse, DapDataBreakpointRecord,
        DapDisassembledInstruction, DapFunctionBreakpointRecord, DapInstructionBreakpointRecord,
        DapSessionStatus, DapSessionSummary,
    },
};

pub(super) fn format_summary_lines(summary: &DapSessionSummary) -> Vec<String> {
    let mut lines = vec![format!(
        "Session `{}` [{}] (adapter={})",
        summary.session_id,
        summary.status.as_str(),
        summary.adapter
    )];
    if let Some(ref prog) = summary.program {
        lines.push(format!("Program: {prog}"));
    }
    if let Some(ref parent) = summary.parent_session_id {
        lines.push(format!("Parent session: {parent}"));
    }
    if !summary.child_session_ids.is_empty() {
        lines.push(format!(
            "Child sessions: {}",
            summary.child_session_ids.join(", ")
        ));
    }
    if let Some(ref reason) = summary.stop_reason {
        lines.push(format!(
            "Stopped: reason={reason}{}",
            summary
                .thread_id
                .map_or_default(|tid| format!(", thread={tid}"))
        ));
    }
    lines
}

pub(super) fn format_continue_outcome(outcome: &DapContinueOutcome, verb: &str) -> String {
    let mut lines = format_summary_lines(&outcome.snapshot);
    if outcome.timed_out {
        lines.push(format!("{verb}: debuggee is still running after timeout."));
    } else if outcome.state == DapSessionStatus::Stopped {
        lines.push(format!(
            "{verb} stopped (reason={}).",
            outcome.snapshot.stop_reason.as_deref().unwrap_or("unknown")
        ));
    } else if outcome.state == DapSessionStatus::Terminated {
        lines.push(format!(
            "Program terminated{}.",
            outcome
                .snapshot
                .exit_code
                .map_or_default(|code| format!(" with exit code {code}"))
        ));
    }
    lines.join("\n")
}

pub(super) fn format_function_breakpoints(breakpoints: &[DapFunctionBreakpointRecord]) -> String {
    let mut lines = vec!["Function breakpoints:".to_owned()];
    if breakpoints.is_empty() {
        lines.push("(none)".to_owned());
        return lines.join("\n");
    }
    for bp in breakpoints {
        let mut line = format!(
            "- {}: {}",
            bp.name,
            if bp.verified { "verified" } else { "pending" }
        );
        if let Some(ref cond) = bp.condition {
            line.push_str(" if ");
            line.push_str(cond);
        }
        if let Some(ref hit) = bp.hit_condition {
            line.push_str(" after ");
            line.push_str(hit);
        }
        if let Some(ref msg) = bp.message {
            line.push_str(" (");
            line.push_str(msg);
            line.push(')');
        }
        lines.push(line);
    }
    lines.join("\n")
}

pub(super) fn format_instruction_breakpoints(
    breakpoints: &[DapInstructionBreakpointRecord],
) -> String {
    let mut lines = vec!["Instruction breakpoints:".to_owned()];
    if breakpoints.is_empty() {
        lines.push("(none)".to_owned());
        return lines.join("\n");
    }
    for bp in breakpoints {
        let location = match bp.offset {
            Some(off) if off >= 0 => format!("{}+{off}", bp.instruction_reference),
            Some(off) => format!("{}{off}", bp.instruction_reference),
            None => bp.instruction_reference.clone(),
        };
        let mut line = format!(
            "- {location}: {}",
            if bp.verified { "verified" } else { "pending" }
        );
        if let Some(ref cond) = bp.condition {
            line.push_str(" if ");
            line.push_str(cond);
        }
        if let Some(ref hit) = bp.hit_condition {
            line.push_str(" after ");
            line.push_str(hit);
        }
        if let Some(ref msg) = bp.message {
            line.push_str(" (");
            line.push_str(msg);
            line.push(')');
        }
        lines.push(line);
    }
    lines.join("\n")
}

pub(super) fn format_data_breakpoint_info(info: &DapDataBreakpointInfoResponse) -> String {
    let mut lines = vec![
        format!("Data breakpoint info: {}", info.description),
        format!(
            "Data ID: {}",
            info.data_id.as_deref().unwrap_or("(not available)")
        ),
    ];
    if !info.access_types.is_empty() {
        let types: Vec<&str> = info
            .access_types
            .iter()
            .map(|entry| entry.as_str())
            .collect();
        lines.push(format!("Access types: {}", types.join(", ")));
    }
    if let Some(can_persist) = info.can_persist {
        lines.push(format!(
            "Persistent: {}",
            if can_persist { "yes" } else { "no" }
        ));
    }
    lines.join("\n")
}

pub(super) fn format_data_breakpoints(breakpoints: &[DapDataBreakpointRecord]) -> String {
    let mut lines = vec!["Data breakpoints:".to_owned()];
    if breakpoints.is_empty() {
        lines.push("(none)".to_owned());
        return lines.join("\n");
    }
    for bp in breakpoints {
        let mut line = format!(
            "- {}: {}",
            bp.data_id,
            if bp.verified { "verified" } else { "pending" }
        );
        if let Some(access) = bp.access_type {
            line.push_str(" (");
            line.push_str(access.as_str());
            line.push(')');
        }
        if let Some(ref cond) = bp.condition {
            line.push_str(" if ");
            line.push_str(cond);
        }
        if let Some(ref hit) = bp.hit_condition {
            line.push_str(" after ");
            line.push_str(hit);
        }
        if let Some(ref msg) = bp.message {
            line.push_str(" (");
            line.push_str(msg);
            line.push(')');
        }
        lines.push(line);
    }
    lines.join("\n")
}

pub(super) fn format_disassembly(instructions: &[DapDisassembledInstruction]) -> String {
    let mut lines = vec!["Disassembly:".to_owned()];
    if instructions.is_empty() {
        lines.push("(empty)".to_owned());
        return lines.join("\n");
    }
    let addr_width = instructions
        .iter()
        .map(|ins| ins.address.len())
        .max()
        .unwrap_or(0);
    let bytes_width = instructions
        .iter()
        .map(|ins| ins.instruction_bytes.as_deref().map_or(0, str::len))
        .max()
        .unwrap_or(0)
        .max(2);

    for ins in instructions {
        let mut parts = vec![
            format!("{:<width$}", ins.address, width = addr_width),
            format!(
                "{:<width$}",
                ins.instruction_bytes.as_deref().unwrap_or(""),
                width = bytes_width
            ),
            ins.instruction.clone(),
        ];
        if let Some(ref sym) = ins.symbol {
            parts.push(format!("<{sym}>"));
        }
        if let Some(ref loc) = ins.location {
            let base = loc
                .path
                .as_deref()
                .or(loc.name.as_deref())
                .unwrap_or("<unknown>");
            let label = match (ins.line, ins.column) {
                (Some(line), Some(col)) => format!("[{base}:{line}:{col}]"),
                (Some(line), None) => format!("[{base}:{line}]"),
                (None, _) => format!("[{base}]"),
            };
            parts.push(label);
        }
        let joined = parts
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(joined.trim_end().to_owned());
    }
    lines.join("\n")
}

pub(super) fn format_custom_response(command: &str, body: &Value) -> String {
    let mut clean = body.clone();
    sanitize_strings(&mut clean);
    let serialized = serde_json::to_string_pretty(&clean).unwrap_or_else(|_| "null".to_owned());
    format!("{command} response:\n{serialized}")
}

/// Remove terminal control sequences from every string and object key in `value`.
fn sanitize_strings(value: &mut Value) {
    match value {
        Value::String(text) => *text = sanitize_terminal_text(text),
        Value::Array(items) => items.iter_mut().for_each(sanitize_strings),
        Value::Object(fields) => {
            let previous = std::mem::take(fields);
            let mut sanitized = serde_json::Map::with_capacity(previous.len());
            for (key, mut val) in previous {
                sanitize_strings(&mut val);
                sanitized.insert(sanitize_terminal_text(&key), val);
            }
            *fields = sanitized;
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Build the result of an action. The adapter and the debugged program choose most of its text, so
/// terminal control sequences are removed from all of it.
pub(super) fn build_dap_output(
    text: &str,
    classification: &DebugActionClassification,
    mut payload: Value,
) -> ToolOutput {
    let text = sanitize_terminal_text(text);
    sanitize_strings(&mut payload);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_owned(), json!(classification.action.as_str()));
        obj.insert("read_only".to_owned(), json!(classification.is_read_only));
        obj.insert(
            "scheduling_class".to_owned(),
            json!(classification.scheduling_class),
        );
        obj.insert(
            "approval_severity".to_owned(),
            json!(classification.approval_severity),
        );
    }
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: payload,
        is_error: false,
        artifacts: Vec::new(),
    }
}
