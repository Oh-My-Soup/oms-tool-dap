//! Arguments of a call of the debug tool.

use oms_sdk::SdkError;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    policy::{DebugAction, DebugActionClassification, classify_debug_action},
    types::{DapDataBreakpointAccessType, DapEvaluateContext},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DapToolInput {
    pub(super) action: DebugAction,
    #[serde(default)]
    pub(super) session_id: Option<String>,
    #[serde(default)]
    pub(super) adapter: Option<String>,
    #[serde(default)]
    pub(super) program: Option<String>,
    #[serde(default)]
    pub(super) args: Option<Vec<String>>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) stop_on_entry: Option<bool>,
    #[serde(default)]
    pub(super) file: Option<String>,
    #[serde(default)]
    pub(super) line: Option<u32>,
    #[serde(default)]
    pub(super) function: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) condition: Option<String>,
    #[serde(default)]
    pub(super) hit_condition: Option<String>,
    #[serde(default)]
    pub(super) instruction_reference: Option<String>,
    #[serde(default)]
    pub(super) data_id: Option<String>,
    #[serde(default)]
    pub(super) access_type: Option<DapDataBreakpointAccessType>,
    #[serde(default)]
    pub(super) offset: Option<i64>,
    #[serde(default)]
    pub(super) instruction_offset: Option<i64>,
    #[serde(default)]
    pub(super) instruction_count: Option<u32>,
    #[serde(default)]
    pub(super) resolve_symbols: Option<bool>,
    #[serde(default)]
    pub(super) memory_reference: Option<String>,
    #[serde(default)]
    pub(super) count: Option<u32>,
    #[serde(default)]
    pub(super) data: Option<String>,
    #[serde(default)]
    pub(super) allow_partial: Option<bool>,
    #[serde(default)]
    pub(super) expression: Option<String>,
    #[serde(default)]
    pub(super) context: Option<String>,
    #[serde(default)]
    pub(super) thread_id: Option<u64>,
    #[serde(default)]
    pub(super) frame_id: Option<u64>,
    #[serde(default)]
    pub(super) scope_id: Option<u64>,
    #[serde(default)]
    pub(super) variable_ref: Option<u64>,
    #[serde(default)]
    pub(super) levels: Option<u32>,
    #[serde(default)]
    pub(super) pid: Option<u64>,
    #[serde(default)]
    pub(super) port: Option<u16>,
    #[serde(default)]
    pub(super) host: Option<String>,
    #[serde(default)]
    pub(super) start_module: Option<u32>,
    #[serde(default)]
    pub(super) module_count: Option<u32>,
    #[serde(default)]
    pub(super) command: Option<String>,
    #[serde(default)]
    pub(super) arguments: Option<Value>,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

impl DapToolInput {
    pub(super) fn parse(arguments: &Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid debug tool arguments: {error}"))
        })
    }

    pub(super) fn classify(&self) -> Result<DebugActionClassification, SdkError> {
        let context = if self.action == DebugAction::Evaluate {
            Some(
                DapEvaluateContext::parse_opt(self.context.as_deref())
                    .map_err(SdkError::InvalidArgument)?,
            )
        } else {
            None
        };
        Ok(classify_debug_action(self.action, context))
    }
}
