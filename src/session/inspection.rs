//! Queries of a debug session: threads, stack, variables, memory, modules and program output.

use oms_contracts::SessionId;
use serde_json::json;

use super::DapSessionManager;
use crate::{
    error::DapError,
    types::{
        DapDisassembledInstruction, DapEvaluateContext, DapEvaluateResponse, DapModule,
        DapReadMemoryResponse, DapScope, DapSessionSummary, DapSource, DapStackFrame, DapThread,
        DapVariable,
    },
};

impl DapSessionManager {
    /// Read-only `threads` inspection.
    pub async fn threads(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
    ) -> Result<(DapSessionSummary, Vec<DapThread>), DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let body = sess.client.send_request("threads", None, None).await?;
        let threads: Vec<DapThread> = body
            .get("threads")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
        Ok((sess.summary().await, threads))
    }

    /// Read-only `stack_trace` (`stackTrace`) inspection.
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
        let frames: Vec<DapStackFrame> = body
            .get("stackFrames")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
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
        let scopes: Vec<DapScope> = body
            .get("scopes")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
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
        let vars: Vec<DapVariable> = body
            .get("variables")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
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
        let sess = self.resolve_session(caller, dap_session_id).await?;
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
        let instructions: Vec<DapDisassembledInstruction> = body
            .get("instructions")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
        Ok((sess.summary().await, instructions))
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
        let sess = self.resolve_session(caller, dap_session_id).await?;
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
        let sources: Vec<DapSource> = body
            .get("sources")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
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
        let modules: Vec<DapModule> = body
            .get("modules")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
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
