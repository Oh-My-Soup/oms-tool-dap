//! Resuming, stepping and pausing the program of a debug session.

use std::time::Duration;

use oms_contracts::SessionId;
use serde_json::json;

use super::DapSessionManager;
use crate::{
    error::DapError,
    types::{DapContinueOutcome, DapSessionStatus, DapSessionSummary},
};

impl DapSessionManager {
    /// Resume execution (`continue`) and await `stopped` or `terminated` (up to `wait_timeout`).
    pub async fn continue_exec(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapContinueOutcome, DapError> {
        self.resume_and_await(caller, dap_session_id, "continue", thread_id, wait_timeout)
            .await
    }

    /// Step over (`next`) and await `stopped` or `terminated`.
    pub async fn step_over(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapContinueOutcome, DapError> {
        self.resume_and_await(caller, dap_session_id, "next", thread_id, wait_timeout)
            .await
    }

    /// Step into (`stepIn`) and await `stopped` or `terminated`.
    pub async fn step_in(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapContinueOutcome, DapError> {
        self.resume_and_await(caller, dap_session_id, "stepIn", thread_id, wait_timeout)
            .await
    }

    /// Step out (`stepOut`) and await `stopped` or `terminated`.
    pub async fn step_out(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapContinueOutcome, DapError> {
        self.resume_and_await(caller, dap_session_id, "stepOut", thread_id, wait_timeout)
            .await
    }

    async fn resume_and_await(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        dap_command: &str,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapContinueOutcome, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let (tid, pre_epoch) = sess
            .client
            .with_runtime(|rt| (thread_id.or(rt.thread_id).unwrap_or(1), rt.stop_epoch))
            .await;

        sess.client
            .update_runtime(|runtime| runtime.status = DapSessionStatus::Running)
            .await;
        sess.client
            .send_request(dap_command, Some(json!({ "threadId": tid })), None)
            .await?;

        let (state, timed_out) = sess
            .client
            .wait_for_stop_or_terminate(pre_epoch, wait_timeout)
            .await;

        Ok(DapContinueOutcome {
            snapshot: sess.summary().await,
            state,
            timed_out,
        })
    }

    /// Pause execution (`pause`) and await `stopped`.
    pub async fn pause(
        &self,
        caller: SessionId,
        dap_session_id: Option<&str>,
        thread_id: Option<u64>,
        wait_timeout: Duration,
    ) -> Result<DapSessionSummary, DapError> {
        let sess = self.resolve_session(caller, dap_session_id).await?;
        let (tid, pre_epoch) = sess
            .client
            .with_runtime(|rt| (thread_id.or(rt.thread_id).unwrap_or(1), rt.stop_epoch))
            .await;

        sess.client
            .send_request("pause", Some(json!({ "threadId": tid })), None)
            .await?;
        sess.client
            .wait_for_stop_or_terminate(pre_epoch, wait_timeout)
            .await;
        Ok(sess.summary().await)
    }
}
