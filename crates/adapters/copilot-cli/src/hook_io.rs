use std::path::PathBuf;

use gate_pipeline::{apply_replace, args, read_existing_for_edit, Proposal, ToolCall};
use host::GatePolicy;
use serde::{Deserialize, Serialize};

/// Copilot CLI's real `preToolUse` hook input, delivered as JSON on
/// stdin, in its native camelCase format (there's also a separate
/// "VS Code compatible" snake_case alias format documented, not used
/// here). Confirmed against the current hooks reference
/// (https://docs.github.com/en/copilot/reference/hooks-reference).
/// Deliberately NOT the same shape as Claude Code's `HookInput` —
/// `toolName`/`toolArgs` here, not `tool_name`/`tool_input`, and no
/// `hook_event_name`/`permission_mode`/`tool_use_id` fields exist at all.
///
/// Accepts both the native camelCase fields and the VS Code-compatible
/// snake_case aliases (`tool_name`/`tool_input`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookInput {
    #[serde(default, alias = "session_id")]
    pub session_id: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub cwd: String,
    #[serde(alias = "tool_name")]
    pub tool_name: String,
    #[serde(alias = "tool_input")]
    pub tool_args: serde_json::Value,
}

/// Copilot CLI's real `preToolUse` hook output shape — a flat top-level
/// object, unlike Claude Code's `hookSpecificOutput`-nested shape.
/// `permission_decision` is `"allow"` or `"deny"` here — this adapter
/// never emits the third documented value, `"ask"` (which Copilot CLI
/// itself treats as `"deny"` under a cloud agent anyway, since
/// `host::CapabilityDecision` is strictly binary with no third state to
/// map it to. `modifiedArgs` (documented, optional) is never set — this
/// adapter only allows/denies, it never rewrites a proposal's arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookOutput {
    #[serde(rename = "permissionDecision")]
    pub permission_decision: String,
    #[serde(rename = "permissionDecisionReason")]
    pub permission_decision_reason: String,
}

impl HookOutput {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self { permission_decision: "allow".to_string(), permission_decision_reason: reason.into() }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self { permission_decision: "deny".to_string(), permission_decision_reason: reason.into() }
    }

    pub fn is_deny(&self) -> bool {
        self.permission_decision == "deny"
    }
}

/// Resolves `tool_args` to a JSON object, tolerating either encoding the
/// current docs leave ambiguous: a native nested object, or a
/// JSON-encoded string (the one concrete sample in the hooks reference's
/// "test it locally" snippet shows `"toolArgs":"{\"command\":\"ls\"}"` —
/// a string containing escaped JSON, not a directly nested object). This
/// isn't a guess about field names (`command` is confirmed by that
/// sample); it's defensive handling of a genuinely ambiguous wire
/// encoding the docs never disambiguate.
fn resolve_tool_args(tool_args: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    match tool_args {
        serde_json::Value::Object(_) => Ok(tool_args.clone()),
        serde_json::Value::String(s) => {
            serde_json::from_str(s).map_err(|e| anyhow::anyhow!("toolArgs string did not contain valid JSON: {e}"))
        }
        other => Err(anyhow::anyhow!("toolArgs was neither an object nor a string: {other:?}")),
    }
}

/// Tools with no filesystem, process or network side effects.
const KNOWN_SAFE_TOOLS: &[&str] = &["report_intent", "update_todo"];

/// Translates a hook invocation into a `ToolCall`.
///
/// `bash{command}` is confirmed by the hooks reference. Copilot CLI's
/// reference still types `toolArgs` as `unknown` for every other tool
/// (github/copilot-cli#3349), so the file tools are handled
/// **conservatively**: they are gated if a recognisable `path` /
/// `file_path` field is present (reads → containment check; writes →
/// containment + protected paths, plus content checks when `file_text` /
/// `content` or `old_str`/`new_str` let us reconstruct the result), and
/// denied if no path can be found. This replaces the old behaviour of
/// silently *allowing* every non-bash tool. Anything else is `Unknown`
/// (denied unless the operator allows it).
pub fn to_tool_call(input: &HookInput, policy: &GatePolicy) -> anyhow::Result<ToolCall> {
    let name = input.tool_name.as_str();
    if KNOWN_SAFE_TOOLS.contains(&name) {
        return Ok(ToolCall::KnownSafe);
    }
    let a = resolve_tool_args(&input.tool_args)?;
    let path_field =
        || args::opt_str_field(&a, "path").or_else(|| args::opt_str_field(&a, "file_path")).map(PathBuf::from);
    let call = match name {
        "bash" | "shell" => {
            ToolCall::Gated(Proposal::ShellCommand { command: args::str_field(&a, "command", name)?.to_string() })
        }
        "view" | "read" => match path_field() {
            Some(path) => ToolCall::Gated(Proposal::FileRead { path }),
            None => ToolCall::Unknown,
        },
        "glob" | "grep" => {
            ToolCall::Gated(Proposal::FileRead { path: path_field().unwrap_or_else(|| PathBuf::from(".")) })
        }
        "create" | "write" => match path_field() {
            Some(path) => {
                let content = args::opt_str_field(&a, "file_text").or_else(|| args::opt_str_field(&a, "content"));
                ToolCall::Gated(Proposal::FileWrite { path, content: content.map(str::to_string) })
            }
            None => ToolCall::Unknown,
        },
        "edit" | "str_replace" | "str_replace_editor" => match path_field() {
            Some(path) => {
                let content = match (args::opt_str_field(&a, "old_str"), args::opt_str_field(&a, "new_str")) {
                    (Some(old), Some(new)) => match read_existing_for_edit(policy, &input.cwd, &path)? {
                        Some(current) => Some(apply_replace(&current, old, new, false)?),
                        None => None,
                    },
                    _ => None,
                };
                ToolCall::Gated(Proposal::FileWrite { path, content })
            }
            None => ToolCall::Unknown,
        },
        _ => ToolCall::Unknown,
    };
    Ok(call)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx() -> (tempfile::TempDir, tempfile::TempDir, GatePolicy) {
        let ws = tempfile::tempdir().unwrap();
        let st = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &st.path().join("a.redb")).unwrap();
        (ws, st, policy)
    }

    fn input_with(tool_name: &str, tool_args: serde_json::Value) -> HookInput {
        HookInput {
            session_id: "test-session".to_string(),
            timestamp: 1704614400000,
            cwd: String::new(),
            tool_name: tool_name.to_string(),
            tool_args,
        }
    }

    #[test]
    fn real_camel_case_payload_parses() {
        let raw = r#"{"timestamp":1704614600000,"cwd":"/w","toolName":"bash","toolArgs":"{\"command\":\"ls\"}"}"#;
        let input: HookInput = serde_json::from_str(raw).unwrap();
        assert_eq!(input.tool_name, "bash");
        let raw = r#"{"cwd":"/w","tool_name":"bash","tool_input":{"command":"ls"}}"#;
        let input: HookInput = serde_json::from_str(raw).unwrap();
        assert_eq!(input.tool_name, "bash");
    }

    #[test]
    fn bash_with_object_or_string_encoded_args() {
        let (_ws, _st, p) = fx();
        for args in [serde_json::json!({ "command": "ls" }), serde_json::Value::String(r#"{"command":"ls"}"#.into())] {
            let call = to_tool_call(&input_with("bash", args), &p).unwrap();
            assert!(matches!(call, ToolCall::Gated(Proposal::ShellCommand { command }) if command == "ls"));
        }
    }

    #[test]
    fn bash_missing_command_field_errors_instead_of_guessing() {
        let (_ws, _st, p) = fx();
        assert!(to_tool_call(&input_with("bash", serde_json::json!({})), &p).is_err());
    }

    #[test]
    fn create_with_path_is_gated_and_without_path_is_unknown() {
        let (_ws, _st, p) = fx();
        let call = to_tool_call(&input_with("create", serde_json::json!({ "path": "out.txt", "file_text": "hi" })), &p)
            .unwrap();
        assert!(matches!(call, ToolCall::Gated(Proposal::FileWrite { content: Some(c), .. }) if c == "hi"));
        let call = to_tool_call(&input_with("create", serde_json::json!({ "something": "else" })), &p).unwrap();
        assert!(matches!(call, ToolCall::Unknown));
    }

    #[test]
    fn edit_reconstructs_when_old_and_new_are_present() {
        let (ws, _st, p) = fx();
        std::fs::write(ws.path().join("f.txt"), "hello world").unwrap();
        let call = to_tool_call(
            &input_with("edit", serde_json::json!({ "path": "f.txt", "old_str": "world", "new_str": "there" })),
            &p,
        )
        .unwrap();
        assert!(matches!(call, ToolCall::Gated(Proposal::FileWrite { content: Some(c), .. }) if c == "hello there"));
    }

    #[test]
    fn unrecognised_tools_are_unknown() {
        let (_ws, _st, p) = fx();
        for t in ["apply_patch", "web_fetch", "github-mcp-server/create_issue"] {
            assert!(matches!(to_tool_call(&input_with(t, serde_json::json!({})), &p).unwrap(), ToolCall::Unknown));
        }
    }
}
