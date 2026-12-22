//! Text and JSON of the results. The adapter and the debugged program choose most of it.

use oms_contracts::{ContentBlock, ToolOutput};
use oms_sdk::sanitize_terminal_text;
use serde_json::{Value, json};

use crate::{
    policy::DebugActionClassification,
    types::{DapContinueOutcome, DapSessionStatus, DapSessionSummary},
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

/// Remove terminal control sequences from every string in `value`.
fn sanitize_strings(value: &mut Value) {
    match value {
        Value::String(text) => *text = sanitize_terminal_text(text),
        Value::Array(items) => items.iter_mut().for_each(sanitize_strings),
        Value::Object(fields) => fields.values_mut().for_each(sanitize_strings),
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
