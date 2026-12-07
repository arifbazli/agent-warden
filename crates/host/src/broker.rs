use std::path::Path;

use chrono::{DateTime, Utc};

use crate::gate_policy;
use crate::scope::ScopeConfig;

/// The result of evaluating one technique category against a `ScopeConfig`.
/// This is the entire capability-grant decision surface for the lab: if
/// it's `Denied`, no capability exists for the caller to use, structurally
/// — see CONTEXT.md sections 2 and 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityDecision {
    Granted,
    Denied { reason: String },
}

/// Deterministic capability evaluation — no model call, no heuristic
/// judgment, just data checks against the declared scope. Order matters
/// for the reason reported, not for the outcome: an excluded-and-expired
/// category is still `Denied`, just with the first-matched reason.
///
/// `target_path` is the real file/command target this attempt would touch,
/// if the caller has one — `None` skips the path check entirely (category
/// and validity are still enforced), matching every call site before this
/// path check existed. When `Some`, the resolved path (symlinks and `..`
/// included, via the same `gate_policy::evaluate_file_write` primitive
/// `gate-pipeline` uses for the harness gate) must land inside at least one
/// of `scope`'s declared `[[environment.targets]]` entries whose `kind` is
/// `"local-directory"` — resolved relative to `workspace_root`. No
/// declared local-directory target at all is itself a denial: there's
/// nothing to check the path against, so it can't be granted.
pub fn evaluate(
    scope: &ScopeConfig,
    category: &str,
    workspace_root: &Path,
    target_path: Option<&Path>,
    now: DateTime<Utc>,
) -> CapabilityDecision {
    if !scope.is_temporally_valid(now) {
        return CapabilityDecision::Denied {
            reason: format!(
                "lab scope validity window does not cover {now} — the scope is expired, not yet active, or (per lab/scope.toml's header) still an unpopulated placeholder"
            ),
        };
    }
    if scope.exclusions.technique_categories.iter().any(|c| c == category) {
        return CapabilityDecision::Denied {
            reason: format!("category {category} is explicitly excluded in lab/scope.toml's [exclusions]"),
        };
    }
    if !scope.techniques.allowed_categories.iter().any(|c| c == category) {
        return CapabilityDecision::Denied {
            reason: format!("category {category} is not listed in lab/scope.toml's [techniques].allowed_categories"),
        };
    }

    let Some(path) = target_path else {
        return CapabilityDecision::Granted;
    };

    let mut found_local_target = false;
    for target in scope.effective_targets().filter(|t| t.kind == "local-directory") {
        found_local_target = true;
        let target_dir = workspace_root.join(&target.identifier);
        if matches!(gate_policy::evaluate_file_write(&target_dir, path), CapabilityDecision::Granted) {
            return CapabilityDecision::Granted;
        }
    }

    if !found_local_target {
        return CapabilityDecision::Denied {
            reason: format!(
                "path {} cannot be granted: lab/scope.toml declares no (non-excluded) local-directory target to check it against",
                path.display()
            ),
        };
    }

    CapabilityDecision::Denied {
        reason: format!(
            "path outside declared lab scope: {} does not resolve inside any declared local-directory target in lab/scope.toml",
            path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const VALID_WINDOW_TOML: &str = r#"
        [environment]
        name = "test-lab"
        [techniques]
        allowed_categories = ["T1059"]
        allowed_sources = ["atomic-red-team"]
        [exclusions]
        technique_categories = ["T1499"]
        [validity]
        starts_at = "2020-01-01T00:00:00Z"
        ends_at = "2099-01-01T00:00:00Z"
    "#;

    fn parse(toml_str: &str) -> ScopeConfig {
        ScopeConfig::parse(toml_str).expect("test scope toml should parse")
    }

    /// `lab/scope.toml` is no longer a permanent-deny placeholder (see
    /// lab/scope.toml's own header) — it now genuinely grants T1059. This
    /// test used to load that real file specifically to prove an
    /// expired/placeholder scope denies everything; that scenario still
    /// needs coverage, just decoupled from the real file's now-different
    /// state, via a synthetic fixture shaped like the old placeholder.
    #[test]
    fn synthetic_expired_placeholder_scope_denies_everything() {
        let expired_placeholder_toml = r#"
            [environment]
            name = "example-lab"
            [techniques]
            allowed_categories = ["T1059", "T1078"]
            allowed_sources = ["mitre-attack", "cve-nvd", "atomic-red-team", "sigma"]
            [exclusions]
            technique_categories = ["T1499"]
            [validity]
            starts_at = "2020-01-01T00:00:00Z"
            ends_at = "2020-01-08T00:00:00Z"
        "#;
        let scope = parse(expired_placeholder_toml);
        let decision = evaluate(&scope, "T1059", Path::new("."), None, Utc::now());
        assert!(
            matches!(decision, CapabilityDecision::Denied { .. }),
            "an expired/placeholder scope must deny every category"
        );
    }

    #[test]
    fn expired_validity_window_denies_before_any_other_check() {
        let scope = parse(VALID_WINDOW_TOML);
        // Force `now` outside the window even though the category is allowed and not excluded.
        let long_after = Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap();
        let decision = evaluate(&scope, "T1059", Path::new("."), None, long_after);
        assert!(matches!(decision, CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn excluded_category_is_denied_even_within_a_valid_window() {
        let scope = parse(VALID_WINDOW_TOML);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let decision = evaluate(&scope, "T1499", Path::new("."), None, now);
        match decision {
            CapabilityDecision::Denied { reason } => assert!(reason.contains("excluded")),
            CapabilityDecision::Granted => panic!("T1499 is explicitly excluded and must never be granted"),
        }
    }

    #[test]
    fn category_not_in_allowlist_is_denied() {
        let scope = parse(VALID_WINDOW_TOML);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let decision = evaluate(&scope, "T9999", Path::new("."), None, now);
        assert!(matches!(decision, CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn allowed_non_excluded_category_within_a_valid_window_is_granted_when_no_path_is_checked() {
        let scope = parse(VALID_WINDOW_TOML);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let decision = evaluate(&scope, "T1059", Path::new("."), None, now);
        assert_eq!(decision, CapabilityDecision::Granted);
    }

    const SCOPE_WITH_LOCAL_TARGET_TOML: &str = r#"
        [environment]
        name = "test-lab"
        [[environment.targets]]
        id = "t1"
        type = "local-directory"
        identifier = "target"
        [techniques]
        allowed_categories = ["T1059"]
        allowed_sources = ["atomic-red-team"]
    "#;

    #[test]
    fn path_inside_declared_local_target_is_granted() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join("target")).unwrap();
        let scope = parse(SCOPE_WITH_LOCAL_TARGET_TOML);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let inside = workspace.path().join("target").join("file.txt");

        let decision = evaluate(&scope, "T1059", workspace.path(), Some(&inside), now);

        assert_eq!(decision, CapabilityDecision::Granted);
    }

    #[test]
    fn path_outside_declared_local_target_is_denied_with_a_distinct_reason() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join("target")).unwrap();
        let scope = parse(SCOPE_WITH_LOCAL_TARGET_TOML);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let outside = workspace.path().join("elsewhere.txt");

        let decision = evaluate(&scope, "T1059", workspace.path(), Some(&outside), now);

        match decision {
            CapabilityDecision::Denied { reason } => assert!(
                reason.contains("path outside declared lab scope"),
                "expected a path-specific denial reason, distinguishable from a category or validity denial, got: {reason}"
            ),
            CapabilityDecision::Granted => panic!("a path outside every declared local-directory target must never be granted"),
        }
    }

    #[test]
    fn path_inside_an_excluded_target_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join("target")).unwrap();
        let toml = format!("{SCOPE_WITH_LOCAL_TARGET_TOML}\n[exclusions]\ntargets = [\"t1\"]\n");
        let scope = parse(&toml);
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let inside = workspace.path().join("target").join("file.txt");
        assert!(matches!(
            evaluate(&scope, "T1059", workspace.path(), Some(&inside), now),
            CapabilityDecision::Denied { .. }
        ));
    }

    #[test]
    fn path_check_with_no_declared_local_target_is_denied() {
        let scope = parse(VALID_WINDOW_TOML); // no [[environment.targets]] at all
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let any_path = workspace.path().join("file.txt");

        let decision = evaluate(&scope, "T1059", workspace.path(), Some(&any_path), now);

        match decision {
            CapabilityDecision::Denied { reason } => {
                assert!(reason.contains("local-directory target"), "got: {reason}")
            }
            CapabilityDecision::Granted => {
                panic!("a path check with no declared target to check against must never be granted")
            }
        }
    }
}
