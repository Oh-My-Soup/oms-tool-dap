//! Source and instruction breakpoints of a debug session.

use std::path::{Path, PathBuf};

use oms_contracts::SessionId;
use serde_json::{Value, json};

use super::{DapSessionManager, ManagedDapSession};
use crate::{
    error::DapError,
    types::{
        DapBreakpointRecord, DapInstructionBreakpointRecord, DapSessionSummary, DapSourceBreakpoint,
    },
};

impl DapSessionManager {
    /// Set a source breakpoint on a workspace-contained `file` + 1-based `line`.
    pub async fn set_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        raw_file: &str,
        line: u32,
        condition: Option<String>,
        hit_condition: Option<String>,
    ) -> Result<(DapSessionSummary, PathBuf, Vec<DapBreakpointRecord>), DapError> {
        if line == 0 {
            return Err(DapError::InvalidArgument(
                "breakpoint `line` must be >= 1".to_owned(),
            ));
        }
        // Fail-closed workspace path check BEFORE touching session or adapter!
        let resolved_file = self.workspace.resolve_contained_path(raw_file)?;
        let sess = self.resolve_session(caller, dap_session_id).await?;

        let desired_specs: Vec<DapSourceBreakpoint> = {
            let mut map = sess.source_breakpoints.lock().await;
            let entries = map.entry(resolved_file.clone()).or_default();
            entries.retain(|entry| entry.line != line);
            entries.push(DapBreakpointRecord {
                id: None,
                verified: false,
                line,
                condition: condition.clone(),
                hit_condition: hit_condition.clone(),
                message: None,
            });
            entries.sort_by_key(|entry| entry.line);
            entries
                .iter()
                .map(|entry| DapSourceBreakpoint {
                    line: entry.line,
                    condition: entry.condition.clone(),
                    hit_condition: entry.hit_condition.clone(),
                })
                .collect()
        };

        let records = self
            .sync_source_breakpoints(&sess, &resolved_file, &desired_specs)
            .await?;
        let summary = sess.summary().await;
        Ok((summary, resolved_file, records))
    }

    /// Remove a source breakpoint from a workspace-contained `file` + `line`.
    pub async fn remove_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        raw_file: &str,
        line: u32,
    ) -> Result<(DapSessionSummary, PathBuf, Vec<DapBreakpointRecord>), DapError> {
        let resolved_file = self.workspace.resolve_contained_path(raw_file)?;
        let sess = self.resolve_session(caller, dap_session_id).await?;

        let desired_specs: Vec<DapSourceBreakpoint> = {
            let mut map = sess.source_breakpoints.lock().await;
            let entries = map.entry(resolved_file.clone()).or_default();
            entries.retain(|entry| entry.line != line);
            entries
                .iter()
                .map(|entry| DapSourceBreakpoint {
                    line: entry.line,
                    condition: entry.condition.clone(),
                    hit_condition: entry.hit_condition.clone(),
                })
                .collect()
        };

        let records = self
            .sync_source_breakpoints(&sess, &resolved_file, &desired_specs)
            .await?;
        if records.is_empty() {
            sess.source_breakpoints.lock().await.remove(&resolved_file);
        }
        let summary = sess.summary().await;
        Ok((summary, resolved_file, records))
    }

    async fn sync_source_breakpoints(
        &self,
        sess: &ManagedDapSession,
        file: &Path,
        specs: &[DapSourceBreakpoint],
    ) -> Result<Vec<DapBreakpointRecord>, DapError> {
        let file_name = file
            .file_name()
            .map_or_default(|n| n.to_string_lossy().into_owned());
        let body = sess
            .client
            .send_request(
                "setBreakpoints",
                Some(json!({
                    "source": {
                        "name": file_name,
                        "path": file.to_string_lossy(),
                    },
                    "breakpoints": specs,
                })),
                None,
            )
            .await?;

        let raw_bps = body
            .get("breakpoints")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut records = Vec::with_capacity(specs.len());
        for (idx, spec) in specs.iter().enumerate() {
            let resp_bp = raw_bps.get(idx);
            records.push(DapBreakpointRecord {
                id: resp_bp.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
                verified: resp_bp
                    .and_then(|bp| bp.get("verified"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                line: resp_bp
                    .and_then(|bp| bp.get("line"))
                    .and_then(Value::as_u64)
                    .and_then(|raw_line| u32::try_from(raw_line).ok())
                    .unwrap_or(spec.line),
                condition: spec.condition.clone(),
                hit_condition: spec.hit_condition.clone(),
                message: resp_bp
                    .and_then(|bp| bp.get("message"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }

        sess.source_breakpoints
            .lock()
            .await
            .insert(file.to_path_buf(), records.clone());
        Ok(records)
    }

    /// Set an instruction breakpoint (`setInstructionBreakpoints`).
    pub async fn set_instruction_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        instruction_reference: String,
        offset: Option<i64>,
        condition: Option<String>,
        hit_condition: Option<String>,
    ) -> Result<(DapSessionSummary, Vec<DapInstructionBreakpointRecord>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_instruction_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setInstructionBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsInstructionBreakpoints`"
                    .to_owned(),
            });
        }

        let desired = {
            let mut list = sess.instruction_breakpoints.lock().await;
            list.retain(|entry| {
                !(entry.instruction_reference == instruction_reference && entry.offset == offset)
            });
            list.push(DapInstructionBreakpointRecord {
                id: None,
                verified: false,
                instruction_reference,
                offset,
                condition,
                hit_condition,
                message: None,
            });
            list.clone()
        };

        let wire_bps: Vec<Value> = desired
            .iter()
            .map(|entry| {
                json!({
                    "instructionReference": entry.instruction_reference,
                    "offset": entry.offset,
                    "condition": entry.condition,
                    "hitCondition": entry.hit_condition,
                })
            })
            .collect();

        let body = sess
            .client
            .send_request(
                "setInstructionBreakpoints",
                Some(json!({ "breakpoints": wire_bps })),
                None,
            )
            .await?;

        let raw_bps = body
            .get("breakpoints")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut updated = Vec::with_capacity(desired.len());
        for (idx, item) in desired.into_iter().enumerate() {
            let response = raw_bps.get(idx);
            updated.push(DapInstructionBreakpointRecord {
                id: response.and_then(|bp| bp.get("id")).and_then(Value::as_u64),
                verified: response
                    .and_then(|bp| bp.get("verified"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                message: response
                    .and_then(|bp| bp.get("message"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                ..item
            });
        }
        *sess.instruction_breakpoints.lock().await = updated.clone();
        Ok((sess.summary().await, updated))
    }
}
