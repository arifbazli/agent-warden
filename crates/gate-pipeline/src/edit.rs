use std::path::Path;

use host::{CapabilityDecision, GatePolicy};

/// Reads an existing file so an adapter can reconstruct the full result of
/// an edit — but only if writing that path would be allowed at all, and
/// only if it's a regular file within the size limit. Returns `Ok(None)`
/// when the path is not writable under `policy` (the caller should still
/// submit a content-less `FileWrite`, which the pipeline will deny with the
/// precise reason). This keeps the gate from ever reading arbitrary files
/// (or `/dev/zero`) on behalf of a proposal it is about to reject.
pub fn read_existing_for_edit(policy: &GatePolicy, cwd: &str, path: &Path) -> anyhow::Result<Option<String>> {
    let Ok(base) = policy.resolve_cwd(cwd) else { return Ok(None) };
    if let CapabilityDecision::Denied { .. } = policy.check_write(&base, path) {
        return Ok(None);
    }
    let resolved = host::resolve_path(&base, path)?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| anyhow::anyhow!("failed to stat '{}' to reconstruct the edit: {e}", resolved.display()))?;
    anyhow::ensure!(meta.is_file(), "'{}' is not a regular file", resolved.display());
    anyhow::ensure!(
        meta.len() <= policy.max_write_bytes(),
        "'{}' is {} bytes, over the {}-byte limit",
        resolved.display(),
        meta.len(),
        policy.max_write_bytes()
    );
    Ok(Some(std::fs::read_to_string(&resolved)?))
}
