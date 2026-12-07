use crate::technique::Technique;

/// Marker content the synthetic technique's guest writes; shared with the
/// defender's post-condition check.
pub const MARKER_CONTENT: &str = "synthetic-proving-technique-executed";

/// Deliberately not a real ATT&CK id, so it is unmistakable in logs.
pub const SYNTHETIC_TECHNIQUE_ID: &str = "SYNTH-0001";

/// `Technique.source` for the synthetic technique; match on this constant.
pub const SYNTHETIC_SOURCE: &str = "synthetic-proving";

/// Builds the synthetic proving technique — **not a real attack technique**.
///
/// It exists only to prove the capability gate → sandbox execution → audit
/// log → `Detected`/`Missed` chain end to end (`DESIGN-execution-engine.md`,
/// Option C): it writes [`MARKER_CONTENT`] to a fixed file inside the lab
/// target. It never goes through real ingestion or the CONTEXT.md §4 source
/// allowlist, and its `test_command` is descriptive only — never executed.
pub fn synthetic_proving_technique() -> Technique {
    Technique {
        id: SYNTHETIC_TECHNIQUE_ID.to_string(),
        guid: "synthetic-proving-marker-write".to_string(),
        name: "Synthetic Proving Technique — Marker File Write".to_string(),
        description: "NOT a real attack technique. Exists solely to prove the \
            attacker->sandbox execution-and-capture mechanism works end to end. \
            Writes a fixed marker string to a file inside the declared lab \
            target directory."
            .to_string(),
        source: SYNTHETIC_SOURCE.to_string(),
        test_command: format!("(synthetic, not literal shell text) write marker {MARKER_CONTENT:?}"),
        platform: "wasm".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_technique_is_clearly_labeled_and_distinct_from_real_sources() {
        let technique = synthetic_proving_technique();

        assert_eq!(technique.id, "SYNTH-0001");
        assert_eq!(technique.source, SYNTHETIC_SOURCE);
        assert_ne!(technique.source, "atomic-red-team");
        assert_eq!(technique.platform, "wasm");
        assert!(technique.description.contains("NOT a real attack technique"));
    }
}
