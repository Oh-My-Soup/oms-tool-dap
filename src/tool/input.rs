//! Arguments of a call of the debug tool.

use oms_sdk::SdkError;
use serde::Deserialize;
use serde_json::{Value, json};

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

/// JSON Schema describing [`DapToolInput`] advertised in [`super::DapTool`]'s `ToolDescriptor`.
pub(super) fn debug_tool_input_schema() -> Value {
    let mut properties = serde_json::Map::new();
    let entries: [(&str, Value); 39] = [
        (
            "action",
            json!({
                "type": "string",
                "enum": [
                    "sessions",
                    "threads",
                    "stack_trace",
                    "scopes",
                    "variables",
                    "disassemble",
                    "read_memory",
                    "loaded_sources",
                    "modules",
                    "output",
                    "launch",
                    "attach",
                    "set_breakpoint",
                    "remove_breakpoint",
                    "set_function_breakpoint",
                    "remove_function_breakpoint",
                    "set_instruction_breakpoint",
                    "remove_instruction_breakpoint",
                    "data_breakpoint_info",
                    "set_data_breakpoint",
                    "remove_data_breakpoint",
                    "continue",
                    "step_over",
                    "step_in",
                    "step_out",
                    "pause",
                    "evaluate",
                    "write_memory",
                    "custom_request",
                    "disconnect",
                    "terminate"
                ],
                "description": "DAP debug action to execute."
            }),
        ),
        ("session_id", json!({ "type": "string" })),
        (
            "adapter",
            json!({
                "type": "string",
                "description": "Name of the debug adapter for `launch` or `attach`. By default chosen from the file extension of `program`."
            }),
        ),
        ("program", json!({ "type": "string" })),
        (
            "args",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        ("cwd", json!({ "type": "string" })),
        ("stop_on_entry", json!({ "type": "boolean" })),
        ("file", json!({ "type": "string" })),
        ("line", json!({ "type": "integer", "minimum": 1 })),
        ("function", json!({ "type": "string" })),
        ("name", json!({ "type": "string" })),
        ("condition", json!({ "type": "string" })),
        ("hit_condition", json!({ "type": "string" })),
        ("instruction_reference", json!({ "type": "string" })),
        ("data_id", json!({ "type": "string" })),
        (
            "access_type",
            json!({ "type": "string", "enum": ["read", "write", "readWrite"] }),
        ),
        ("offset", json!({ "type": "integer" })),
        ("instruction_offset", json!({ "type": "integer" })),
        (
            "instruction_count",
            json!({ "type": "integer", "minimum": 1 }),
        ),
        ("resolve_symbols", json!({ "type": "boolean" })),
        ("memory_reference", json!({ "type": "string" })),
        ("count", json!({ "type": "integer", "minimum": 1 })),
        ("data", json!({ "type": "string" })),
        ("allow_partial", json!({ "type": "boolean" })),
        ("expression", json!({ "type": "string" })),
        (
            "context",
            json!({ "type": "string", "enum": ["watch", "repl", "hover", "variables", "clipboard"] }),
        ),
        ("thread_id", json!({ "type": "integer", "minimum": 1 })),
        ("frame_id", json!({ "type": "integer", "minimum": 0 })),
        ("scope_id", json!({ "type": "integer", "minimum": 0 })),
        ("variable_ref", json!({ "type": "integer", "minimum": 0 })),
        ("levels", json!({ "type": "integer", "minimum": 1 })),
        ("pid", json!({ "type": "integer", "minimum": 1 })),
        (
            "port",
            json!({ "type": "integer", "minimum": 1, "maximum": 65535 }),
        ),
        ("host", json!({ "type": "string" })),
        ("start_module", json!({ "type": "integer", "minimum": 0 })),
        ("module_count", json!({ "type": "integer", "minimum": 1 })),
        ("command", json!({ "type": "string" })),
        ("arguments", json!({ "type": "object" })),
        ("timeout_ms", json!({ "type": "integer", "minimum": 1 })),
    ];
    for (key, value) in entries {
        properties.insert(key.to_owned(), value);
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": ["action"]
    })
}
