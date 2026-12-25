//! Source, function, instruction, and data/watchpoint breakpoints of a debug session.

use std::path::{Path, PathBuf};

use oms_contracts::SessionId;
use serde_json::{Value, json};

use super::{
    DapSessionManager, ManagedDapSession,
    children::{
        map_data_bp_records, map_function_bp_records, map_instruction_bp_records,
        map_source_bp_records,
    },
};
use crate::{
    error::DapError,
    types::{
        DapBreakpointRecord, DapDataBreakpointAccessType, DapDataBreakpointInfoResponse,
        DapDataBreakpointRecord, DapFunctionBreakpointRecord, DapInstructionBreakpointRecord,
        DapSessionSummary, DapSourceBreakpoint, MAX_BREAKPOINTS_PER_SESSION,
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
        let resolved_file = self.state.workspace.resolve_contained_path(raw_file)?;
        let sess = self.resolve_session(caller, dap_session_id).await?;

        let records = self
            .change_source_breakpoints(&sess, &resolved_file, |entries| {
                entries.retain(|entry| entry.line != line);
                if entries.len() >= MAX_BREAKPOINTS_PER_SESSION {
                    return Err(DapError::InvalidArgument(format!(
                        "source breakpoint limit ({MAX_BREAKPOINTS_PER_SESSION}) exceeded for `{}`",
                        resolved_file.display()
                    )));
                }
                entries.push(DapSourceBreakpoint {
                    line,
                    condition,
                    hit_condition,
                });
                entries.sort_by_key(|entry| entry.line);
                Ok(())
            })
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
        let resolved_file = self.state.workspace.resolve_contained_path(raw_file)?;
        let sess = self.resolve_session(caller, dap_session_id).await?;

        let records = self
            .change_source_breakpoints(&sess, &resolved_file, |entries| {
                entries.retain(|entry| entry.line != line);
                Ok(())
            })
            .await?;
        let summary = sess.summary().await;
        Ok((summary, resolved_file, records))
    }

    /// Send the changed breakpoints of `file`. They are recorded only if the adapter takes them,
    /// because a request always names all of them, and a wrong one would make every later request
    /// fail.
    async fn change_source_breakpoints(
        &self,
        sess: &ManagedDapSession,
        file: &Path,
        change: impl FnOnce(&mut Vec<DapSourceBreakpoint>) -> Result<(), DapError>,
    ) -> Result<Vec<DapBreakpointRecord>, DapError> {
        let _one_change = sess.tree_breakpoint_change.lock().await;
        let mut specs: Vec<DapSourceBreakpoint> = sess
            .source_breakpoints
            .lock()
            .await
            .get(file)
            .map_or_default(|entries| {
                entries
                    .iter()
                    .map(|entry| DapSourceBreakpoint {
                        line: entry.line,
                        condition: entry.condition.clone(),
                        hit_condition: entry.hit_condition.clone(),
                    })
                    .collect()
            });
        change(&mut specs)?;

        let file_name = file
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        let args = json!({
            "source": {
                "name": file_name,
                "path": file.to_string_lossy(),
            },
            "breakpoints": specs,
        });
        let body = sess
            .client
            .send_request("setBreakpoints", Some(args.clone()), None)
            .await?;

        let records = map_source_bp_records(specs.clone(), &body);
        {
            let mut by_file = sess.source_breakpoints.lock().await;
            if records.is_empty() {
                by_file.remove(file);
            } else {
                by_file.insert(file.to_path_buf(), records.clone());
            }
        }

        // Best-effort propagate updated source breakpoints to live sibling/child sessions in tree.
        for peer in self.state.live_tree_peers(sess).await {
            if let Ok(peer_body) = peer
                .client
                .send_request("setBreakpoints", Some(args.clone()), None)
                .await
            {
                let peer_records = map_source_bp_records(specs.clone(), &peer_body);
                let mut peer_map = peer.source_breakpoints.lock().await;
                if peer_records.is_empty() {
                    peer_map.remove(file);
                } else {
                    peer_map.insert(file.to_path_buf(), peer_records);
                }
            }
        }

        Ok(records)
    }

    /// Set a function breakpoint (`setFunctionBreakpoints`).
    pub async fn set_function_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        function_name: String,
        condition: Option<String>,
        hit_condition: Option<String>,
    ) -> Result<(DapSessionSummary, Vec<DapFunctionBreakpointRecord>), DapError> {
        let name = function_name.trim().to_owned();
        if name.is_empty() {
            return Err(DapError::InvalidArgument(
                "function breakpoint `function` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_function_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setFunctionBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsFunctionBreakpoints`"
                    .to_owned(),
            });
        }

        let updated = self
            .change_function_breakpoints(&sess, |entries| {
                entries.retain(|entry| entry.name != name);
                if entries.len() >= MAX_BREAKPOINTS_PER_SESSION {
                    return Err(DapError::InvalidArgument(format!(
                        "function breakpoint limit ({MAX_BREAKPOINTS_PER_SESSION}) exceeded"
                    )));
                }
                entries.push(DapFunctionBreakpointRecord {
                    id: None,
                    verified: false,
                    name,
                    condition,
                    hit_condition,
                    message: None,
                });
                entries.sort_by(|left, right| left.name.cmp(&right.name));
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    /// Remove a function breakpoint (`setFunctionBreakpoints`).
    pub async fn remove_function_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        function_name: &str,
    ) -> Result<(DapSessionSummary, Vec<DapFunctionBreakpointRecord>), DapError> {
        let name = function_name.trim();
        if name.is_empty() {
            return Err(DapError::InvalidArgument(
                "function breakpoint `function` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_function_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setFunctionBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsFunctionBreakpoints`"
                    .to_owned(),
            });
        }

        let updated = self
            .change_function_breakpoints(&sess, |entries| {
                entries.retain(|entry| entry.name != name);
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    async fn change_function_breakpoints(
        &self,
        sess: &ManagedDapSession,
        change: impl FnOnce(&mut Vec<DapFunctionBreakpointRecord>) -> Result<(), DapError>,
    ) -> Result<Vec<DapFunctionBreakpointRecord>, DapError> {
        let _one_change = sess.tree_breakpoint_change.lock().await;
        let mut desired = sess.function_breakpoints.lock().await.clone();
        change(&mut desired)?;

        let args = serialize_function_breakpoints(&desired);
        let body = sess
            .client
            .send_request("setFunctionBreakpoints", Some(args.clone()), None)
            .await?;
        let updated = map_function_bp_records(desired.clone(), &body);
        *sess.function_breakpoints.lock().await = updated.clone();

        for peer in self.state.live_tree_peers(sess).await {
            if peer
                .client
                .capabilities()
                .await
                .supports_function_breakpoints
            {
                if let Ok(peer_body) = peer
                    .client
                    .send_request("setFunctionBreakpoints", Some(args.clone()), None)
                    .await
                {
                    *peer.function_breakpoints.lock().await =
                        map_function_bp_records(desired.clone(), &peer_body);
                }
            }
        }
        Ok(updated)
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
        let iref = instruction_reference.trim().to_owned();
        if iref.is_empty() {
            return Err(DapError::InvalidArgument(
                "instruction breakpoint `instruction_reference` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_instruction_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setInstructionBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsInstructionBreakpoints`"
                    .to_owned(),
            });
        }

        let updated = self
            .change_instruction_breakpoints(&sess, |desired| {
                desired.retain(|entry| {
                    !(entry.instruction_reference == iref && entry.offset == offset)
                });
                if desired.len() >= MAX_BREAKPOINTS_PER_SESSION {
                    return Err(DapError::InvalidArgument(format!(
                        "instruction breakpoint limit ({MAX_BREAKPOINTS_PER_SESSION}) exceeded"
                    )));
                }
                desired.push(DapInstructionBreakpointRecord {
                    id: None,
                    verified: false,
                    instruction_reference: iref,
                    offset,
                    condition,
                    hit_condition,
                    message: None,
                });
                desired.sort_by(|left, right| {
                    left.instruction_reference
                        .cmp(&right.instruction_reference)
                        .then_with(|| left.offset.cmp(&right.offset))
                });
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    /// Remove an instruction breakpoint (`setInstructionBreakpoints`). When `offset` is `None`,
    /// removes every instruction breakpoint matching `instruction_reference`.
    pub async fn remove_instruction_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        instruction_reference: &str,
        offset: Option<i64>,
    ) -> Result<(DapSessionSummary, Vec<DapInstructionBreakpointRecord>), DapError> {
        let iref = instruction_reference.trim();
        if iref.is_empty() {
            return Err(DapError::InvalidArgument(
                "instruction breakpoint `instruction_reference` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_instruction_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setInstructionBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsInstructionBreakpoints`"
                    .to_owned(),
            });
        }

        let updated = self
            .change_instruction_breakpoints(&sess, |desired| {
                desired.retain(|entry| {
                    if entry.instruction_reference != iref {
                        return true;
                    }
                    offset.is_some() && entry.offset != offset
                });
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    async fn change_instruction_breakpoints(
        &self,
        sess: &ManagedDapSession,
        change: impl FnOnce(&mut Vec<DapInstructionBreakpointRecord>) -> Result<(), DapError>,
    ) -> Result<Vec<DapInstructionBreakpointRecord>, DapError> {
        let _one_change = sess.tree_breakpoint_change.lock().await;
        let mut desired = sess.instruction_breakpoints.lock().await.clone();
        change(&mut desired)?;

        let args = serialize_instruction_breakpoints(&desired);
        let body = sess
            .client
            .send_request("setInstructionBreakpoints", Some(args.clone()), None)
            .await?;
        let updated = map_instruction_bp_records(desired.clone(), &body);
        *sess.instruction_breakpoints.lock().await = updated.clone();

        for peer in self.state.live_tree_peers(sess).await {
            if peer
                .client
                .capabilities()
                .await
                .supports_instruction_breakpoints
            {
                if let Ok(peer_body) = peer
                    .client
                    .send_request("setInstructionBreakpoints", Some(args.clone()), None)
                    .await
                {
                    *peer.instruction_breakpoints.lock().await =
                        map_instruction_bp_records(desired.clone(), &peer_body);
                }
            }
        }
        Ok(updated)
    }

    /// Query whether a variable or expression supports data/watchpoint breakpoints
    /// (`dataBreakpointInfo`).
    pub async fn data_breakpoint_info(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        name: &str,
        variables_reference: Option<u64>,
        frame_id: Option<u64>,
    ) -> Result<(DapSessionSummary, DapDataBreakpointInfoResponse), DapError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(DapError::InvalidArgument(
                "data_breakpoint_info `name` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_data_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "dataBreakpointInfo".to_owned(),
                message: "current adapter does not advertise `supportsDataBreakpoints`".to_owned(),
            });
        }

        let mut args = serde_json::Map::new();
        args.insert("name".to_owned(), Value::String(trimmed.to_owned()));
        if let Some(vref) = variables_reference {
            args.insert("variablesReference".to_owned(), json!(vref));
        }
        if let Some(fid) = frame_id {
            args.insert("frameId".to_owned(), json!(fid));
        }
        let body = sess
            .client
            .send_request("dataBreakpointInfo", Some(Value::Object(args)), None)
            .await?;
        let info: DapDataBreakpointInfoResponse =
            serde_json::from_value(body).map_err(|error| {
                DapError::Protocol(format!("invalid DAP dataBreakpointInfo response: {error}"))
            })?;
        Ok((sess.summary().await, info))
    }

    /// Set a data/watchpoint breakpoint (`setDataBreakpoints`).
    pub async fn set_data_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        data_id: String,
        access_type: Option<DapDataBreakpointAccessType>,
        condition: Option<String>,
        hit_condition: Option<String>,
    ) -> Result<(DapSessionSummary, Vec<DapDataBreakpointRecord>), DapError> {
        let trimmed = data_id.trim().to_owned();
        if trimmed.is_empty() {
            return Err(DapError::InvalidArgument(
                "data breakpoint `data_id` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_data_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setDataBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsDataBreakpoints`".to_owned(),
            });
        }

        let updated = self
            .change_data_breakpoints(&sess, |desired| {
                desired.retain(|entry| entry.data_id != trimmed);
                if desired.len() >= MAX_BREAKPOINTS_PER_SESSION {
                    return Err(DapError::InvalidArgument(format!(
                        "data breakpoint limit ({MAX_BREAKPOINTS_PER_SESSION}) exceeded"
                    )));
                }
                desired.push(DapDataBreakpointRecord {
                    id: None,
                    verified: false,
                    data_id: trimmed,
                    access_type,
                    condition,
                    hit_condition,
                    message: None,
                });
                desired.sort_by(|left, right| left.data_id.cmp(&right.data_id));
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    /// Remove a data/watchpoint breakpoint (`setDataBreakpoints`).
    pub async fn remove_data_breakpoint(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        data_id: &str,
    ) -> Result<(DapSessionSummary, Vec<DapDataBreakpointRecord>), DapError> {
        let trimmed = data_id.trim();
        if trimmed.is_empty() {
            return Err(DapError::InvalidArgument(
                "data breakpoint `data_id` must not be empty".to_owned(),
            ));
        }
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let caps = sess.client.capabilities().await;
        if !caps.supports_data_breakpoints {
            return Err(DapError::AdapterCommandFailed {
                command: "setDataBreakpoints".to_owned(),
                message: "current adapter does not advertise `supportsDataBreakpoints`".to_owned(),
            });
        }

        let updated = self
            .change_data_breakpoints(&sess, |desired| {
                desired.retain(|entry| entry.data_id != trimmed);
                Ok(())
            })
            .await?;
        Ok((sess.summary().await, updated))
    }

    async fn change_data_breakpoints(
        &self,
        sess: &ManagedDapSession,
        change: impl FnOnce(&mut Vec<DapDataBreakpointRecord>) -> Result<(), DapError>,
    ) -> Result<Vec<DapDataBreakpointRecord>, DapError> {
        let _one_change = sess.tree_breakpoint_change.lock().await;
        let mut desired = sess.data_breakpoints.lock().await.clone();
        change(&mut desired)?;

        let args = serialize_data_breakpoints(&desired);
        let body = sess
            .client
            .send_request("setDataBreakpoints", Some(args.clone()), None)
            .await?;
        let updated = map_data_bp_records(desired.clone(), &body);
        *sess.data_breakpoints.lock().await = updated.clone();

        for peer in self.state.live_tree_peers(sess).await {
            if peer.client.capabilities().await.supports_data_breakpoints {
                if let Ok(peer_body) = peer
                    .client
                    .send_request("setDataBreakpoints", Some(args.clone()), None)
                    .await
                {
                    *peer.data_breakpoints.lock().await =
                        map_data_bp_records(desired.clone(), &peer_body);
                }
            }
        }
        Ok(updated)
    }
}

/// Serialize `setFunctionBreakpoints` request arguments, omitting `None` optional fields.
pub(super) fn serialize_function_breakpoints(entries: &[DapFunctionBreakpointRecord]) -> Value {
    let wire: Vec<Value> = entries
        .iter()
        .map(|entry| {
            let mut obj = serde_json::Map::new();
            obj.insert("name".to_owned(), Value::String(entry.name.clone()));
            if let Some(ref cond) = entry.condition {
                obj.insert("condition".to_owned(), Value::String(cond.clone()));
            }
            if let Some(ref hit) = entry.hit_condition {
                obj.insert("hitCondition".to_owned(), Value::String(hit.clone()));
            }
            Value::Object(obj)
        })
        .collect();
    json!({ "breakpoints": wire })
}

/// Serialize `setInstructionBreakpoints` request arguments, omitting `None` optional fields.
pub(super) fn serialize_instruction_breakpoints(
    entries: &[DapInstructionBreakpointRecord],
) -> Value {
    let wire: Vec<Value> = entries
        .iter()
        .map(|entry| {
            let mut obj = serde_json::Map::new();
            obj.insert(
                "instructionReference".to_owned(),
                Value::String(entry.instruction_reference.clone()),
            );
            if let Some(off) = entry.offset {
                obj.insert("offset".to_owned(), json!(off));
            }
            if let Some(ref cond) = entry.condition {
                obj.insert("condition".to_owned(), Value::String(cond.clone()));
            }
            if let Some(ref hit) = entry.hit_condition {
                obj.insert("hitCondition".to_owned(), Value::String(hit.clone()));
            }
            Value::Object(obj)
        })
        .collect();
    json!({ "breakpoints": wire })
}

/// Serialize `setDataBreakpoints` request arguments, omitting `None` optional fields.
pub(super) fn serialize_data_breakpoints(entries: &[DapDataBreakpointRecord]) -> Value {
    let wire: Vec<Value> = entries
        .iter()
        .map(|entry| {
            let mut obj = serde_json::Map::new();
            obj.insert("dataId".to_owned(), Value::String(entry.data_id.clone()));
            if let Some(access) = entry.access_type {
                obj.insert(
                    "accessType".to_owned(),
                    Value::String(access.as_str().to_owned()),
                );
            }
            if let Some(ref cond) = entry.condition {
                obj.insert("condition".to_owned(), Value::String(cond.clone()));
            }
            if let Some(ref hit) = entry.hit_condition {
                obj.insert("hitCondition".to_owned(), Value::String(hit.clone()));
            }
            Value::Object(obj)
        })
        .collect();
    json!({ "breakpoints": wire })
}
