//! Deterministic checks on proposed file content.
//!
//! Replaces the former WASI "dry-run", which wrote the content into an
//! empty scratch directory and therefore could never fail — it produced no
//! evidence. These checks can actually reject a proposal.

use std::sync::OnceLock;

use regex::Regex;

/// Named patterns for credential material that should never be written
/// into a repository by an agent.
fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            ("private key block", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
            ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
            ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
            ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
            ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ]
        .into_iter()
        .map(|(name, re)| (name, Regex::new(re).expect("static secret pattern compiles")))
        .collect()
    })
}

/// `Ok(())` if the content passes, otherwise the reason it was rejected.
/// The reason never includes the matched content itself.
pub fn check_content(content: &str, max_bytes: u64) -> Result<(), String> {
    if content.len() as u64 > max_bytes {
        return Err(format!("proposed content is {} bytes, over the {max_bytes}-byte limit", content.len()));
    }
    if content.contains('\0') {
        return Err("proposed content contains NUL bytes (binary content is not allowed through the text tools)".into());
    }
    if let Some((name, _)) = secret_patterns().iter().find(|(_, re)| re.is_match(content)) {
        return Err(format!("proposed content appears to contain secret material ({name})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_source_passes() {
        assert!(check_content("fn main() {\n    println!(\"hi\");\n}\n", 1024).is_ok());
    }

    #[test]
    fn oversize_content_is_rejected() {
        assert!(check_content(&"a".repeat(11), 10).is_err());
    }

    #[test]
    fn nul_bytes_are_rejected() {
        assert!(check_content("a\0b", 10).is_err());
    }

    #[test]
    fn secrets_are_rejected_without_echoing_them() {
        // Built at runtime so this file itself doesn't trip secret scanners.
        let key = format!("-----BEGIN {}PRIVATE KEY-----\nabc\n", "OPENSSH ");
        let aws = format!("aws_key = \"{}{}\"", "AKIA", "ABCDEFGHIJKLMNOP");
        let gh = format!("{}_{}", "ghp", "a".repeat(36));
        for content in [key, aws.clone(), gh] {
            let err = check_content(&content, 1 << 20).unwrap_err();
            assert!(!err.contains("ABCDEFGHIJKLMNOP"), "reason must not leak the secret: {err}");
        }
    }
}
