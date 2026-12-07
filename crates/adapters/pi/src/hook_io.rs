use std::path::PathBuf;

use gate_pipeline::{args, completed, read_existing_for_edit, CompletedWrite, Expectation, Proposal, ToolCall};
use host::GatePolicy;
use serde::{Deserialize, Serialize};

/// The JSON body the companion TS extension (`extension/pi-gate.ts`)
/// POSTs to this bridge for every intercepted `tool_call` event:
/// `event.toolName`, `event.input` and Pi's `ctx.cwd`. The cwd is only a
/// base for relative paths; it must resolve inside the bridge's pinned
/// workspace root or the call is denied.
#[derive(Debug, Clone, Deserialize)]
pub struct BridgeRequest {
    #[serde(rename = "toolName")]
    pub tool_name: String,
    pub input: serde_json::Value,
    #[serde(default)]
    pub cwd: String,
    /// `"pre"` (default, from `tool_call`) or `"post"` (from `tool_result`,
    /// re-checking a completed write).
    #[serde(default)]
    pub phase: String,
}

/// The bridge's own response protocol. This is NOT Pi's actual hook
/// wire format — Pi's real decision channel is the TS extension's own
/// return value (`undefined` or `{ block: true, reason }`); this JSON
/// is only the internal contract between this Rust process and its TS
/// shim, which translates `granted`/`reason` into that shape itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BridgeDecision {
    pub granted: bool,
    pub reason: String,
}

impl BridgeDecision {
    pub fn granted(reason: impl Into<String>) -> Self {
        Self { granted: true, reason: reason.into() }
    }

    pub fn denied(reason: impl Into<String>) -> Self {
        Self { granted: false, reason: reason.into() }
    }
}

/// Reconstructs the full resulting file content for Pi's `edit` tool,
/// whose schema (confirmed directly from source,
/// `src/core/tools/edit.ts`) is an array of non-overlapping targeted
/// replacements applied against the *original* file, not incrementally:
/// each `oldText` "must be unique in the original file and must not
/// overlap with any other edits[].oldText in the same call" (quoted from
/// `edit.ts`'s own schema description). Validates uniqueness and
/// non-overlap against the true original content, then applies every
/// replacement in one pass — errors rather than guessing if either
/// constraint is violated, since silently applying overlapping or
/// non-unique edits could produce content Pi's own tool would have
/// rejected.
fn apply_pi_edits(original: &str, edits: &[(String, String)]) -> anyhow::Result<String> {
    let mut ranges: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (old_text, new_text) in edits {
        let occurrences: Vec<usize> = original.match_indices(old_text.as_str()).map(|(i, _)| i).collect();
        match occurrences.len() {
            0 => return Err(anyhow::anyhow!("oldText not found in file: {old_text:?}")),
            1 => ranges.push((occurrences[0], occurrences[0] + old_text.len(), new_text.as_str())),
            n => return Err(anyhow::anyhow!("oldText appears {n} times in the file, must be unique: {old_text:?}")),
        }
    }

    ranges.sort_by_key(|&(start, _, _)| start);
    for i in 1..ranges.len() {
        if ranges[i].0 < ranges[i - 1].1 {
            return Err(anyhow::anyhow!("edits[] entries overlap, which the schema forbids"));
        }
    }

    let mut result = String::with_capacity(original.len());
    let mut cursor = 0;
    for (start, end, new_text) in ranges {
        result.push_str(&original[cursor..start]);
        result.push_str(new_text);
        cursor = end;
    }
    result.push_str(&original[cursor..]);
    Ok(result)
}

/// Mirrors Pi's own path normalisation (`resolveToCwd` in
/// `core/tools/path-utils`): strips a leading `@`, normalises unicode
/// spaces, and expands `~` to the home directory — so the gate checks the
/// same file Pi will actually touch.
pub fn normalize_pi_path(raw: &str) -> PathBuf {
    let s: String =
        raw.chars().map(|c| if c != ' ' && c.is_whitespace() && c != '\n' && c != '\t' { ' ' } else { c }).collect();
    let s = s.strip_prefix('@').unwrap_or(&s);
    if s == "~" || s.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(s.trim_start_matches('~').trim_start_matches('/'));
        }
    }
    PathBuf::from(s)
}

/// Translates one intercepted `tool_call` event into a `ToolCall`.
///
/// Schemas confirmed from Pi's built-in tools (`core/tools/*.ts`):
/// `bash{command}`, `write{path, content}`, `edit{path, edits[{oldText,
/// newText}]}`, `read{path}`, `grep/find/ls{path?}`. Any other tool
/// (including tools added by other extensions) is `Unknown` and denied
/// unless the operator allows it.
pub fn to_tool_call(
    tool_name: &str,
    input: &serde_json::Value,
    cwd: &str,
    policy: &GatePolicy,
) -> anyhow::Result<ToolCall> {
    let call = match tool_name {
        "bash" => ToolCall::Gated(Proposal::ShellCommand {
            command: args::str_field(input, "command", tool_name)?.to_string(),
        }),
        "write" => ToolCall::Gated(Proposal::FileWrite {
            path: normalize_pi_path(args::str_field(input, "path", tool_name)?),
            content: Some(args::str_field(input, "content", tool_name)?.to_string()),
        }),
        "edit" => {
            let path = normalize_pi_path(args::str_field(input, "path", tool_name)?);
            let edits_value = input
                .get("edits")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow::anyhow!("edit input missing array field 'edits'"))?;
            let mut edits = Vec::with_capacity(edits_value.len());
            for entry in edits_value {
                edits.push((
                    args::str_field(entry, "oldText", "edits[]")?.to_string(),
                    args::str_field(entry, "newText", "edits[]")?.to_string(),
                ));
            }
            let content = match read_existing_for_edit(policy, cwd, &path)? {
                Some(current) => Some(apply_pi_edits(&current, &edits)?),
                None => None,
            };
            ToolCall::Gated(Proposal::FileWrite { path, content })
        }
        "read" => {
            ToolCall::Gated(Proposal::FileRead { path: normalize_pi_path(args::str_field(input, "path", tool_name)?) })
        }
        "grep" | "find" | "ls" => ToolCall::Gated(Proposal::FileRead {
            path: args::opt_str_field(input, "path").map(normalize_pi_path).unwrap_or_else(|| PathBuf::from(".")),
        }),
        _ => ToolCall::Unknown,
    };
    Ok(call)
}

/// Maps a completed `write`/`edit` to the write that should now be on disk.
pub fn to_completed_write(tool_name: &str, input: &serde_json::Value) -> anyhow::Result<Option<CompletedWrite>> {
    let write = match tool_name {
        "write" => completed(
            normalize_pi_path(args::str_field(input, "path", tool_name)?),
            Expectation::FullContent(args::str_field(input, "content", tool_name)?.to_string()),
        ),
        "edit" => {
            let snippets = input
                .get("edits")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|e| args::opt_str_field(e, "newText").map(str::to_string)).collect())
                .unwrap_or_default();
            completed(normalize_pi_path(args::str_field(input, "path", tool_name)?), Expectation::Contains(snippets))
        }
        _ => return Ok(None),
    };
    Ok(Some(write))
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

    #[test]
    fn bash_and_write_translate() {
        let (_ws, _st, p) = fx();
        let call = to_tool_call("bash", &serde_json::json!({ "command": "echo hello" }), "", &p).unwrap();
        assert!(matches!(call, ToolCall::Gated(Proposal::ShellCommand { command }) if command == "echo hello"));
        let call = to_tool_call("write", &serde_json::json!({ "path": "@out.txt", "content": "hi" }), "", &p).unwrap();
        assert!(
            matches!(call, ToolCall::Gated(Proposal::FileWrite { path, content: Some(c) }) if path == std::path::Path::new("out.txt") && c == "hi")
        );
    }

    #[test]
    fn missing_fields_error_instead_of_guessing() {
        let (_ws, _st, p) = fx();
        assert!(to_tool_call("bash", &serde_json::json!({}), "", &p).is_err());
        assert!(to_tool_call("edit", &serde_json::json!({ "path": "x" }), "", &p).is_err());
    }

    #[test]
    fn edit_applies_multiple_non_overlapping_edits_against_the_original() {
        let (ws, _st, p) = fx();
        std::fs::write(ws.path().join("f.txt"), "alpha beta gamma").unwrap();
        let input = serde_json::json!({ "path": "f.txt", "edits": [
            { "oldText": "alpha", "newText": "A" }, { "oldText": "gamma", "newText": "G" }
        ]});
        let call = to_tool_call("edit", &input, "", &p).unwrap();
        assert!(matches!(call, ToolCall::Gated(Proposal::FileWrite { content: Some(c), .. }) if c == "A beta G"));
    }

    #[test]
    fn edit_with_non_unique_old_text_errors_instead_of_guessing() {
        let (ws, _st, p) = fx();
        std::fs::write(ws.path().join("f.txt"), "a a").unwrap();
        let input = serde_json::json!({ "path": "f.txt", "edits": [{ "oldText": "a", "newText": "b" }] });
        assert!(to_tool_call("edit", &input, "", &p).is_err());
    }

    #[test]
    fn pi_path_normalisation_matches_pi() {
        assert_eq!(normalize_pi_path("@src/x.rs"), PathBuf::from("src/x.rs"));
        assert_eq!(normalize_pi_path("a\u{202F}b"), PathBuf::from("a b"));
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(normalize_pi_path("~/.ssh/id_rsa"), PathBuf::from(home).join(".ssh/id_rsa"));
        }
    }

    #[test]
    fn unknown_tools_are_unknown() {
        let (_ws, _st, p) = fx();
        assert!(matches!(to_tool_call("subagent", &serde_json::json!({}), "", &p).unwrap(), ToolCall::Unknown));
    }
}
