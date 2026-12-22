//! What the events of an adapter say about the debugged program.

use std::collections::VecDeque;

use serde_json::Value;

use crate::types::{BoundedOutputRing, DapBufferedEvent, DapSessionStatus};

/// Limit for the bodies of all buffered events together. The program chooses how much it prints, and
/// one event can be as large as a frame.
const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// Live adapter-event-driven mutable state tracked by [`DapClient`](super::DapClient).
#[derive(Debug)]
pub struct LiveDapRuntimeState {
    pub status: DapSessionStatus,
    pub initialized_seen: bool,
    pub thread_id: Option<u64>,
    pub stop_reason: Option<String>,
    pub stop_description: Option<String>,
    pub hit_breakpoint_ids: Vec<u64>,
    pub exit_code: Option<i64>,
    pub stop_epoch: u64,
    pub output_ring: BoundedOutputRing,
    pub events: VecDeque<DapBufferedEvent>,
    pub max_buffered_events: usize,
    event_bytes: usize,
}

/// Where and why the program stopped.
#[derive(Debug)]
pub(crate) struct StopState {
    status: DapSessionStatus,
    stop_epoch: u64,
    reason: Option<String>,
    description: Option<String>,
    hit_breakpoint_ids: Vec<u64>,
}

impl LiveDapRuntimeState {
    pub(super) fn new(max_output_bytes: usize, max_buffered_events: usize) -> Self {
        Self {
            status: DapSessionStatus::Launching,
            initialized_seen: false,
            thread_id: None,
            stop_reason: None,
            stop_description: None,
            hit_breakpoint_ids: Vec::new(),
            exit_code: None,
            stop_epoch: 0,
            output_ring: BoundedOutputRing::new(max_output_bytes),
            events: VecDeque::with_capacity(max_buffered_events.min(64)),
            max_buffered_events: max_buffered_events.max(16),
            event_bytes: 0,
        }
    }

    pub(super) fn ingest_event(&mut self, seq: u64, event: String, body: Option<Value>) {
        match event.as_str() {
            "initialized" => {
                self.initialized_seen = true;
                if self.status == DapSessionStatus::Launching {
                    self.status = DapSessionStatus::Configuring;
                }
            }
            "stopped" => {
                self.status = DapSessionStatus::Stopped;
                self.stop_epoch = self.stop_epoch.saturating_add(1);
                if let Some(ref payload) = body {
                    self.stop_reason = payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    self.stop_description = payload
                        .get("description")
                        .and_then(Value::as_str)
                        .or_else(|| payload.get("text").and_then(Value::as_str))
                        .map(str::to_owned);
                    if let Some(tid) = payload.get("threadId").and_then(Value::as_u64) {
                        self.thread_id = Some(tid);
                    }
                    self.hit_breakpoint_ids = payload
                        .get("hitBreakpointIds")
                        .and_then(Value::as_array)
                        .map_or_default(|arr| arr.iter().filter_map(Value::as_u64).collect());
                }
            }
            "continued" => {
                self.mark_running();
            }
            "output" => {
                if let Some(text) = body
                    .as_ref()
                    .and_then(|payload| payload.get("output"))
                    .and_then(Value::as_str)
                {
                    self.output_ring.push(text);
                }
            }
            "exited" => {
                if let Some(code) = body
                    .as_ref()
                    .and_then(|payload| payload.get("exitCode"))
                    .and_then(Value::as_i64)
                {
                    self.exit_code = Some(code);
                }
            }
            "terminated" => {
                self.status = DapSessionStatus::Terminated;
                self.stop_epoch = self.stop_epoch.saturating_add(1);
            }
            _ => {}
        }

        self.record(DapBufferedEvent { seq, event, body });
    }

    /// Keep the newest events within [`MAX_EVENT_BYTES`]. An event that is larger than that loses
    /// its body.
    fn record(&mut self, mut event: DapBufferedEvent) {
        let mut size = event.body.as_ref().map_or(0, json_size);
        if size > MAX_EVENT_BYTES {
            event.body = None;
            size = 0;
        }
        while self.events.len() >= self.max_buffered_events
            || self.event_bytes.saturating_add(size) > MAX_EVENT_BYTES
        {
            let Some(oldest) = self.events.pop_front() else {
                break;
            };
            let freed = oldest.body.as_ref().map_or(0, json_size);
            self.event_bytes = self.event_bytes.saturating_sub(freed);
        }
        self.event_bytes = self.event_bytes.saturating_add(size);
        self.events.push_back(event);
    }

    /// The program runs, so the last stop no longer describes it. Adapters need not send a
    /// `continued` event after a request to resume.
    pub(crate) fn mark_running(&mut self) -> StopState {
        let stop = StopState {
            status: self.status,
            stop_epoch: self.stop_epoch,
            reason: self.stop_reason.take(),
            description: self.stop_description.take(),
            hit_breakpoint_ids: std::mem::take(&mut self.hit_breakpoint_ids),
        };
        if self.status != DapSessionStatus::Terminated {
            self.status = DapSessionStatus::Running;
        }
        stop
    }

    /// Take [`Self::mark_running`] back, because the adapter refused to resume. An event that came
    /// in the meantime counts more.
    pub(crate) fn restore_stop(&mut self, stop: StopState) {
        if self.status != DapSessionStatus::Running || self.stop_epoch != stop.stop_epoch {
            return;
        }
        self.status = stop.status;
        self.stop_reason = stop.reason;
        self.stop_description = stop.description;
        self.hit_breakpoint_ids = stop.hit_breakpoint_ids;
    }
}

/// About how much memory `value` takes.
fn json_size(value: &Value) -> usize {
    let content = match value {
        Value::String(text) => text.len(),
        Value::Array(items) => items.iter().map(json_size).sum(),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| name.len().saturating_add(json_size(value)))
            .sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    };
    content.saturating_add(size_of::<Value>())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn buffered_events_have_a_limit_in_bytes() {
        let mut state = LiveDapRuntimeState::new(64, 256);
        let body = json!({ "output": "x".repeat(MAX_EVENT_BYTES / 4) });
        for seq in 1..=20 {
            state.ingest_event(seq, "output".to_owned(), Some(body.clone()));
        }
        let kept: Vec<u64> = state.events.iter().map(|event| event.seq).collect();
        assert_eq!(kept, [18, 19, 20]);

        let huge = json!({ "output": "x".repeat(2 * MAX_EVENT_BYTES) });
        state.ingest_event(21, "output".to_owned(), Some(huge));
        let last = state.events.back().expect("the event itself is kept");
        assert_eq!((last.seq, &last.body), (21, &None));
        assert_eq!(state.events.len(), 4);
    }
}
