use std::path::Path;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Deserialize;

/// Target `type`s this crate knows how to enforce.
pub const KNOWN_TARGET_KINDS: &[&str] = &["local-directory"];

/// Mirrors `lab/scope.toml`'s shape exactly. See CONTEXT.md section 3
/// ("Lab scope lock") — this is the structural boundary lab capability
/// grants are derived from, parsed as-is with no defaults invented beyond
/// what the file itself declares optional.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    pub environment: Environment,
    pub techniques: Techniques,
    #[serde(default)]
    pub exclusions: Exclusions,
    #[serde(default)]
    pub validity: Option<Validity>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub name: String,
    /// `None` when the environment has no cloud account at all (e.g. a
    /// local/container-only lab target) — genuinely absent, not defaulted
    /// to a fake or empty account. `host::evaluate` has never read this
    /// field for any capability decision; it exists for documentation.
    #[serde(default)]
    pub account: Option<Account>,
    /// Same absence semantics as `account` — `None` when there's no
    /// network boundary to declare (e.g. no VPC for a local target).
    #[serde(default)]
    pub network: Option<Network>,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub provider: String,
    pub account_id: String,
    pub region: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub vpc_id: String,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub identifier: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Techniques {
    #[serde(default)]
    pub allowed_categories: Vec<String>,
    #[serde(default)]
    pub allowed_sources: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusions {
    #[serde(default)]
    pub technique_categories: Vec<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
}

impl ScopeConfig {
    /// Parses and validates a scope file. Unknown keys are rejected (a typo
    /// such as `[exclusion]` must not silently drop an exclusion), and so
    /// is an inverted validity window or an unknown target type.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let scope: Self = toml::from_str(text)?;
        scope.validate()?;
        Ok(scope)
    }

    fn validate(&self) -> Result<()> {
        if let Some(v) = &self.validity {
            anyhow::ensure!(v.starts_at < v.ends_at, "[validity] starts_at must be before ends_at");
        }
        for t in &self.environment.targets {
            anyhow::ensure!(
                KNOWN_TARGET_KINDS.contains(&t.kind.as_str()),
                "target {:?} has unknown type {:?} (known: {KNOWN_TARGET_KINDS:?})",
                t.id,
                t.kind
            );
        }
        Ok(())
    }

    /// Declared targets minus anything listed (by id) in
    /// `[exclusions].targets` — exclusions always win.
    pub fn effective_targets(&self) -> impl Iterator<Item = &Target> {
        self.environment.targets.iter().filter(|t| !self.exclusions.targets.iter().any(|x| x == &t.id))
    }

    /// First non-excluded `local-directory` target, if any.
    pub fn local_directory_target(&self) -> Option<&Target> {
        self.effective_targets().find(|t| t.kind == "local-directory")
    }

    /// A category is in scope only if it's both declared allowed AND not
    /// explicitly excluded. Exclusions always win — see `lab/scope.toml`'s
    /// own comment: "Exclusions always take precedence over allowances."
    pub fn allows_category(&self, category: &str) -> bool {
        self.techniques.allowed_categories.iter().any(|c| c == category)
            && !self.exclusions.technique_categories.iter().any(|c| c == category)
    }

    pub fn allows_source(&self, source: &str) -> bool {
        self.techniques.allowed_sources.iter().any(|s| s == source)
    }

    /// `None` validity means open-ended (per the file's own comment: "Leave
    /// unset for an open-ended scope"). A `Some` window must contain `now`.
    pub fn is_temporally_valid(&self, now: DateTime<Utc>) -> bool {
        match &self.validity {
            None => true,
            Some(v) => now >= v.starts_at && now <= v.ends_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misspelled_table_is_rejected_not_silently_ignored() {
        let toml = r#"
            [environment]
            name = "x"
            [techniques]
            allowed_categories = ["T1059"]
            [exclusion]
            technique_categories = ["T1059"]
        "#;
        assert!(ScopeConfig::parse(toml).is_err());
    }

    #[test]
    fn inverted_validity_window_is_rejected() {
        let toml = r#"
            [environment]
            name = "x"
            [techniques]
            [validity]
            starts_at = "2030-01-01T00:00:00Z"
            ends_at = "2020-01-01T00:00:00Z"
        "#;
        assert!(ScopeConfig::parse(toml).is_err());
    }

    #[test]
    fn excluded_targets_are_not_effective() {
        let toml = r#"
            [environment]
            name = "x"
            [[environment.targets]]
            id = "a"
            type = "local-directory"
            identifier = "a"
            [techniques]
            [exclusions]
            targets = ["a"]
        "#;
        let scope = ScopeConfig::parse(toml).unwrap();
        assert!(scope.local_directory_target().is_none());
    }

    #[test]
    fn real_lab_scope_parses() {
        ScopeConfig::load("../../lab/scope.toml").unwrap();
    }
}
