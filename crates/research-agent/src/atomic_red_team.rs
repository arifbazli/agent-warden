use std::io::Read;

use serde::Deserialize;

use crate::technique::Technique;

const REPO_RAW_HOST: &str = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team";

/// Atomic Red Team commit every fetch is pinned to, so the ingested
/// content can't change underneath the lab (or be swapped by a compromised
/// `master`). Bump deliberately, reviewing the upstream diff. Can be
/// overridden with `WARDEN_ART_COMMIT`, which must also be a full 40-hex SHA.
pub const PINNED_COMMIT: &str = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6";

/// Upper bound on one atomics YAML download.
const MAX_YAML_BYTES: u64 = 4 * 1024 * 1024;

/// `T1234` or `T1234.567` — anything else is refused before it can be
/// interpolated into a URL.
pub fn is_valid_technique_id(id: &str) -> bool {
    let b = id.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    }
}

fn is_full_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn pinned_commit() -> anyhow::Result<String> {
    match std::env::var("WARDEN_ART_COMMIT") {
        Ok(sha) if !sha.is_empty() => {
            anyhow::ensure!(is_full_sha(&sha), "WARDEN_ART_COMMIT must be a full 40-character lowercase commit SHA");
            Ok(sha)
        }
        _ => Ok(PINNED_COMMIT.to_string()),
    }
}

/// Raw URL for one category's atomics file at the pinned commit.
pub fn atomics_url(category: &str) -> anyhow::Result<String> {
    anyhow::ensure!(is_valid_technique_id(category), "refusing to fetch invalid ATT&CK technique id {category:?}");
    Ok(format!("{REPO_RAW_HOST}/{}/atomics/{category}/{category}.yaml", pinned_commit()?))
}

/// Mirrors only the fields of an `atomics/<ID>/<ID>.yaml` file this crate
/// actually uses. Everything else in the real file (dependencies,
/// input_arguments, elevation_required, etc.) is deliberately not modeled —
/// we read `executor.command` verbatim and pass it through unparsed, per
/// the "no rewriting, no reinterpreting" constraint.
#[derive(Debug, Deserialize)]
struct AtomicFile {
    attack_technique: String,
    #[serde(default)]
    atomic_tests: Vec<AtomicTest>,
}

#[derive(Debug, Deserialize)]
struct AtomicTest {
    name: String,
    #[serde(default)]
    auto_generated_guid: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    supported_platforms: Vec<String>,
    executor: Executor,
}

#[derive(Debug, Deserialize)]
struct Executor {
    #[serde(default)]
    command: Option<String>,
}

/// Outcome of attempting to fetch one declared category's atomics
/// definition. `not_found_upstream` distinguishes "this category has no
/// top-level Atomic Red Team file" (e.g. it was fully split into
/// sub-techniques not covered by the exact declared ID) from a genuine
/// fetch/parse error, so callers can report an honest negative result
/// instead of treating it as a failure.
#[derive(Debug, Default)]
pub struct FetchOutcome {
    pub category: String,
    pub techniques: Vec<Technique>,
    pub not_found_upstream: bool,
}

/// Fetches and parses `atomics/<category>/<category>.yaml` from the public
/// Atomic Red Team repository at `PINNED_COMMIT`. `category` must be the exact ATT&CK ID as
/// declared in `lab/scope.toml` — no sub-technique expansion, no fallback
/// search. Every `atomic_test` with a runnable `executor.command` becomes
/// one `Technique`; tests with no command (manual-only steps) are skipped.
pub fn fetch_category(category: &str) -> anyhow::Result<FetchOutcome> {
    let url = atomics_url(category)?;
    let response = ureq::get(&url).call();
    let text = match response {
        Ok(resp) => {
            let mut text = String::new();
            resp.into_reader().take(MAX_YAML_BYTES + 1).read_to_string(&mut text)?;
            anyhow::ensure!(text.len() as u64 <= MAX_YAML_BYTES, "{url} is larger than {MAX_YAML_BYTES} bytes");
            text
        }
        Err(ureq::Error::Status(404, _)) => {
            return Ok(FetchOutcome { category: category.to_string(), not_found_upstream: true, ..Default::default() })
        }
        Err(e) => return Err(e.into()),
    };

    let parsed: AtomicFile = serde_yaml::from_str(&text)?;
    let techniques = parsed
        .atomic_tests
        .into_iter()
        .filter_map(|test| {
            let command = test.executor.command?;
            Some(Technique {
                id: parsed.attack_technique.clone(),
                guid: test.auto_generated_guid,
                name: test.name,
                description: test.description.trim().to_string(),
                source: "atomic-red-team".to_string(),
                test_command: command,
                platform: test.supported_platforms.into_iter().next().unwrap_or_default(),
            })
        })
        .collect();

    Ok(FetchOutcome { category: category.to_string(), techniques, not_found_upstream: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_ids_are_validated_before_use_in_urls() {
        assert!(is_valid_technique_id("T1059"));
        assert!(is_valid_technique_id("T1059.001"));
        for bad in ["", "T105", "T10599", "t1059", "T1059/../../x", "T1059.01", "../T1059", "T1059?x=1"] {
            assert!(!is_valid_technique_id(bad), "{bad:?} must be rejected");
            assert!(atomics_url(bad).is_err());
        }
    }

    #[test]
    fn urls_are_pinned_to_a_commit_not_a_branch() {
        let url = atomics_url("T1059").unwrap();
        assert!(url.contains(PINNED_COMMIT) || std::env::var("WARDEN_ART_COMMIT").is_ok());
        assert!(!url.contains("/master/"));
        assert!(is_full_sha(PINNED_COMMIT));
    }
}
