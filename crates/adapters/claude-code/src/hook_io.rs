#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use gate_pipeline::{apply_replace, args, read_existing_for_edit, Proposal, ToolCall};
use host::GatePolicy;
use serde::{Deserialize, Serialize};

/// Claude Code's real `PreToolUse` hook input, delivered as JSON on stdin.
/// Field names and shape confirmed against the current hooks reference
/// (code.claude.com/docs/en/hooks.md), not assumed from memory — this
/// schema has changed over time. `tool_input`'s shape varies by
/// `tool_name`, so it's kept as raw JSON here and parsed per-tool in
/// `to_tool_call`.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub prompt_id: String,
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: String,
    #[serde(default)]
    pub hook_event_name: String,
    pub tool_name: String,
    pub tool_input: serde_json::Value,
    #[serde(default)]
    pub tool_use_id: String,
}

/// Claude Code's real `PreToolUse` hook output shape, confirmed field for
/// field against the current hooks reference
/// (https://code.claude.com/docs/en/hooks.md): `hookSpecificOutput`
/// nesting `hookEventName`/`permissionDecision`/`permissionDecisionReason`,
/// all camelCase. `permission_decision` is `"allow"` or `"deny"` here —
/// this adapter never emits the third documented value, `"escalate"`,
/// since `host::CapabilityDecision` is strictly binary (Granted/Denied)
/// with no third state to map it to. The schema also documents optional
/// fields this adapter doesn't set (`retry`, `additionalContext`,
/// `systemMessage`, `continue`, `terminalSequence`) — omitted here since
/// nothing in this adapter's decision needs them, not because they were
/// missed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookOutput {
    #[serde(rename = "hookSpecificOutput")]
    pub hook_specific_output: HookSpecificOutput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookSpecificOutput {
    #[serde(rename = "hookEventName")]
    pub hook_event_name: String,
    #[serde(rename = "permissionDecision")]
    pub permission_decision: String,
    #[serde(rename = "permissionDecisionReason")]
    pub permission_decision_reason: String,
}

impl HookOutput {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            hook_specific_output: HookSpecificOutput {
                hook_event_name: "PreToolUse".to_string(),
                permission_decision: "allow".to_string(),
                permission_decision_reason: reason.into(),
            },
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            hook_specific_output: HookSpecificOutput {
                hook_event_name: "PreToolUse".to_string(),
                permission_decision: "deny".to_string(),
                permission_decision_reason: reason.into(),
            },
        }
    }

    pub fn is_deny(&self) -> bool {
        self.hook_specific_output.permission_decision == "deny"
    }
}

/// Tools with no filesystem, process or network side effects.
const KNOWN_SAFE_TOOLS: &[&str] = &[
    "TodoWrite",
    "TodoRead",
    "Task",
    "Agent",
    "ExitPlanMode",
    "BashOutput",
    "KillShell",
    "KillBash",
    "AskUserQuestion",
];

/// Translates a `PreToolUse` payload into a `ToolCall`.
///
/// Field names follow the hooks/tools reference
/// (code.claude.com/docs/en/hooks.md, …/tools-reference):
/// `Bash{command}`, `Write{file_path, content}`,
/// `Edit{file_path, old_string, new_string, replace_all?}`,
/// `MultiEdit{file_path, edits[]}`, `NotebookEdit{notebook_path}`,
/// `Read{file_path}`, `Glob/Grep{path?}`, `LS{path}`.
/// Anything else (WebFetch, WebSearch, `mcp__*`, new tools) is `Unknown`
/// and therefore denied unless the operator allows it.
///
/// Edits are reconstructed into full file content via
/// `gate_pipeline::read_existing_for_edit`, which refuses to read the file
/// at all if writing it wouldn't be allowed.
pub fn to_tool_call(input: &HookInput, policy: &GatePolicy) -> anyhow::Result<ToolCall> {
    let ti = &input.tool_input;
    let name = input.tool_name.as_str();
    let call = match name {
        "Bash" => {
            ToolCall::Gated(Proposal::ShellCommand { command: args::str_field(ti, "command", name)?.to_string() })
        }
        "Write" => ToolCall::Gated(Proposal::FileWrite {
            path: PathBuf::from(args::str_field(ti, "file_path", name)?),
            content: Some(args::str_field(ti, "content", name)?.to_string()),
        }),
        "Edit" => {
            let path = PathBuf::from(args::str_field(ti, "file_path", name)?);
            let old = args::str_field(ti, "old_string", name)?;
            let new = args::str_field(ti, "new_string", name)?;
            let replace_all = ti.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
            let content = match read_existing_for_edit(policy, &input.cwd, &path)? {
                Some(current) => Some(apply_replace(&current, old, new, replace_all)?),
                None => None,
            };
            ToolCall::Gated(Proposal::FileWrite { path, content })
        }
        "MultiEdit" => {
            let path = PathBuf::from(args::str_field(ti, "file_path", name)?);
            let edits = ti
                .get("edits")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow::anyhow!("MultiEdit input missing array field 'edits'"))?;
            let content = match read_existing_for_edit(policy, &input.cwd, &path)? {
                Some(mut current) => {
                    for e in edits {
                        let replace_all = e.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
                        current = apply_replace(
                            &current,
                            args::str_field(e, "old_string", "MultiEdit edits[]")?,
                            args::str_field(e, "new_string", "MultiEdit edits[]")?,
                            replace_all,
                        )?;
                    }
                    Some(current)
                }
                None => None,
            };
            ToolCall::Gated(Proposal::FileWrite { path, content })
        }
        "NotebookEdit" => ToolCall::Gated(Proposal::FileWrite {
            path: PathBuf::from(args::str_field(ti, "notebook_path", name)?),
            content: None,
        }),
        "Read" => ToolCall::Gated(Proposal::FileRead { path: PathBuf::from(args::str_field(ti, "file_path", name)?) }),
        "LS" => ToolCall::Gated(Proposal::FileRead { path: PathBuf::from(args::str_field(ti, "path", name)?) }),
        "Glob" | "Grep" => {
            ToolCall::Gated(Proposal::FileRead { path: PathBuf::from(args::opt_str_field(ti, "path").unwrap_or(".")) })
        }
        n if KNOWN_SAFE_TOOLS.contains(&n) => ToolCall::KnownSafe,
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

    fn input_with(tool_name: &str, cwd: &Path, tool_input: serde_json::Value) -> HookInput {
        HookInput {
            session_id: "test-session".to_string(),
            prompt_id: "test-prompt".to_string(),
            cwd: cwd.display().to_string(),
            permission_mode: "default".to_string(),
            hook_event_name: "PreToolUse".to_string(),
            tool_name: tool_name.to_string(),
            tool_input,
            tool_use_id: "toolu_test".to_string(),
        }
    }

    fn written(call: ToolCall) -> (PathBuf, Option<String>) {
        match call {
            ToolCall::Gated(Proposal::FileWrite { path, content }) => (path, content),
            other => panic!("expected FileWrite, got {other:?}"),
        }
    }

    #[test]
    fn bash_and_write_translate() {
        let (ws, _st, p) = fx();
        let call =
            to_tool_call(&input_with("Bash", ws.path(), serde_json::json!({ "command": "echo hi" })), &p).unwrap();
        assert!(matches!(call, ToolCall::Gated(Proposal::ShellCommand { command }) if command == "echo hi"));
        let call = to_tool_call(
            &input_with("Write", ws.path(), serde_json::json!({ "file_path": "out.txt", "content": "hi" })),
            &p,
        )
        .unwrap();
        assert_eq!(written(call), (PathBuf::from("out.txt"), Some("hi".to_string())));
    }

    #[test]
    fn missing_fields_error_instead_of_guessing() {
        let (ws, _st, p) = fx();
        assert!(to_tool_call(&input_with("Bash", ws.path(), serde_json::json!({})), &p).is_err());
        assert!(to_tool_call(
            &input_with("Edit", ws.path(), serde_json::json!({ "file_path": "x", "new_string": "b" })),
            &p
        )
        .is_err());
    }

    #[test]
    fn edit_reconstructs_content_relative_to_cwd() {
        let (ws, _st, p) = fx();
        std::fs::create_dir(ws.path().join("sub")).unwrap();
        std::fs::write(ws.path().join("sub/out.txt"), "hello world").unwrap();
        let input = input_with(
            "Edit",
            &ws.path().join("sub"),
            serde_json::json!({ "file_path": "out.txt", "old_string": "world", "new_string": "there" }),
        );
        assert_eq!(written(to_tool_call(&input, &p).unwrap()).1.as_deref(), Some("hello there"));
    }

    #[test]
    fn multiedit_applies_edits_sequentially() {
        let (ws, _st, p) = fx();
        let f = ws.path().join("m.txt");
        std::fs::write(&f, "a b c").unwrap();
        let input = input_with(
            "MultiEdit",
            ws.path(),
            serde_json::json!({ "file_path": f, "edits": [
                { "old_string": "a", "new_string": "x" },
                { "old_string": "x b", "new_string": "y" }
            ]}),
        );
        assert_eq!(written(to_tool_call(&input, &p).unwrap()).1.as_deref(), Some("y c"));
    }

    #[test]
    fn edit_of_a_file_outside_the_workspace_is_never_read() {
        let (ws, _st, p) = fx();
        let outside = tempfile::tempdir().unwrap();
        let f = outside.path().join("secret.txt");
        std::fs::write(&f, "world").unwrap();
        let input = input_with(
            "Edit",
            ws.path(),
            serde_json::json!({ "file_path": f, "old_string": "world", "new_string": "x" }),
        );
        // No content reconstructed (the file was never read); the pipeline denies on the path.
        assert_eq!(written(to_tool_call(&input, &p).unwrap()).1, None);
    }

    #[test]
    fn unknown_and_known_safe_tools_are_classified() {
        let (ws, _st, p) = fx();
        for t in ["WebFetch", "WebSearch", "mcp__github__create_issue", "SomeFutureTool"] {
            assert!(matches!(
                to_tool_call(&input_with(t, ws.path(), serde_json::json!({})), &p).unwrap(),
                ToolCall::Unknown
            ));
        }
        assert!(matches!(
            to_tool_call(&input_with("TodoWrite", ws.path(), serde_json::json!({})), &p).unwrap(),
            ToolCall::KnownSafe
        ));
    }
}
