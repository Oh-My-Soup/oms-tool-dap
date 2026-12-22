//! What the events of an adapter say about the debugged program.

use std::collections::VecDeque;

use serde_json::Value;

use crate::types::{BoundedOutputRing, DapBufferedEvent, DapSessionStatus};

/// Live adapter-event-driven mutable state tracked by [`DapClient`].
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
                self.status = DapSessionStatus::Running;
                self.stop_reason = None;
                self.stop_description = None;
                self.hit_breakpoint_ids.clear();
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

        if self.events.len() >= self.max_buffered_events {
            self.events.pop_front();
        }
        self.events.push_back(DapBufferedEvent { seq, event, body });
    }
}
