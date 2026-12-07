//! Trusted, pinned configuration for the harness gate.
//!
//! Everything security-relevant here comes from the *operator* (command-line
//! flags, environment variables of the hook command, or a config file that
//! lives outside the workspace) — never from the agent's hook payload. In
//! particular the workspace root is fixed when the gate starts; the
//! payload's `cwd` is only ever used as a base for relative paths, and only
//! if it is itself inside the pinned root.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::broker::CapabilityDecision;
use crate::gate_policy::{evaluate_containment, resolve_path};

/// Paths (relative to the workspace root) an agent may never write to,
/// because writing them would let it disable the gate, tamper with
/// evidence, or get code executed outside the gate's view.
pub const DEFAULT_PROTECTED_PATHS: &[&str] = &[
    ".git",
    ".claude",
    ".pi",
    ".copilot",
    ".github",
    ".vscode",
    ".idea",
    ".devcontainer",
    ".audit",
    ".cargo/config",
    ".cargo/config.toml",
    ".envrc",
];

/// Default cap on proposed file content size.
pub const DEFAULT_MAX_WRITE_BYTES: u64 = 5 * 1024 * 1024;

/// Optional TOML config file (`--config <path>` / `WARDEN_GATE_CONFIG`). It must
/// live outside the workspace, otherwise the agent could edit its own policy.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateConfigFile {
    workspace_root: Option<PathBuf>,
    audit_db: Option<PathBuf>,
    /// Replaces `DEFAULT_PROTECTED_PATHS` entirely if set.
    protected_paths: Option<Vec<String>>,
    /// Added on top of the (default or replaced) protected paths.
    #[serde(default)]
    extra_protected_paths: Vec<String>,
    /// Extra programs the shell policy should allow (arguments are still
    /// path-checked). Use sparingly: every interpreter added here is a way
    /// to run arbitrary code.
    #[serde(default)]
    extra_shell_programs: Vec<String>,
    /// Harness tool names that are allowed without any gate check.
    #[serde(default)]
    allowed_ungated_tools: Vec<String>,
    max_write_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct GatePolicy {
    workspace_root: PathBuf,
    audit_db: PathBuf,
    protected_paths: Vec<PathBuf>,
    extra_shell_programs: Vec<String>,
    allowed_ungated_tools: Vec<String>,
    max_write_bytes: u64,
    audit_chain_key: Option<Vec<u8>>,
}

impl GatePolicy {
    /// Builds a policy with default protected paths. Fails if the root can't
    /// be resolved or the audit database would live inside the workspace.
    pub fn new(workspace_root: &Path, audit_db: &Path) -> Result<Self> {
        let workspace_root = std::fs::canonicalize(workspace_root)
            .with_context(|| format!("workspace root {} could not be resolved", workspace_root.display()))?;
        let audit_db_resolved = resolve_path(&workspace_root, audit_db)
            .with_context(|| format!("audit db path {} could not be resolved", audit_db.display()))?;
        if audit_db_resolved.starts_with(&workspace_root) {
            bail!(
                "audit db {} is inside the workspace root {} — the agent could tamper with it; move it outside",
                audit_db_resolved.display(),
                workspace_root.display()
            );
        }
        Ok(Self {
            workspace_root,
            audit_db: audit_db_resolved,
            protected_paths: DEFAULT_PROTECTED_PATHS.iter().map(PathBuf::from).collect(),
            extra_shell_programs: Vec::new(),
            allowed_ungated_tools: Vec::new(),
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            audit_chain_key: None,
        })
    }

    /// Loads the policy from command-line arguments and environment
    /// variables. Precedence: flag > env var > config file > default.
    ///
    /// Flags: `--workspace-root <dir>`, `--config <file>`, `--audit-db <file>`.
    /// Env: `WARDEN_WORKSPACE_ROOT`, `WARDEN_GATE_CONFIG`, `WARDEN_AUDIT_DB`,
    /// `WARDEN_AUDIT_KEY` (HMAC key for the audit hash chain).
    ///
    /// There is deliberately **no** fallback to the process's or payload's
    /// current directory for the workspace root: if it isn't configured,
    /// loading fails and the caller must deny.
    pub fn from_args_and_env(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut flag_root = None;
        let mut flag_config = None;
        let mut flag_audit = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (arg.clone(), None),
            };
            let mut value = || -> Result<String> {
                match inline.clone() {
                    Some(v) => Ok(v),
                    None => args.next().with_context(|| format!("{name} needs a value")),
                }
            };
            match name.as_str() {
                "--workspace-root" => flag_root = Some(PathBuf::from(value()?)),
                "--config" => flag_config = Some(PathBuf::from(value()?)),
                "--audit-db" => flag_audit = Some(PathBuf::from(value()?)),
                other => bail!("unknown argument {other:?}"),
            }
        }

        let env_path = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let config_path = flag_config.or_else(|| env_path("WARDEN_GATE_CONFIG"));
        let file = match &config_path {
            Some(p) => {
                let text =
                    std::fs::read_to_string(p).with_context(|| format!("reading gate config {}", p.display()))?;
                toml::from_str::<GateConfigFile>(&text)
                    .with_context(|| format!("parsing gate config {}", p.display()))?
            }
            None => GateConfigFile::default(),
        };

        let root = flag_root
            .or_else(|| env_path("WARDEN_WORKSPACE_ROOT"))
            .or(file.workspace_root.clone())
            .context("no workspace root configured: pass --workspace-root, set WARDEN_WORKSPACE_ROOT, or set workspace_root in the gate config")?;
        let audit_db = flag_audit
            .or_else(|| env_path("WARDEN_AUDIT_DB"))
            .or(file.audit_db.clone())
            .map(Ok)
            .unwrap_or_else(default_audit_db_path)?;

        let mut policy = Self::new(&root, &audit_db)?;

        if let Some(cfg) = &config_path {
            let cfg = std::fs::canonicalize(cfg)?;
            if cfg.starts_with(&policy.workspace_root) {
                bail!("gate config {} is inside the workspace — the agent could rewrite its own policy", cfg.display());
            }
        }

        if let Some(list) = file.protected_paths {
            policy.protected_paths = list.iter().map(PathBuf::from).collect();
        }
        policy.protected_paths.extend(file.extra_protected_paths.iter().map(PathBuf::from));
        policy.extra_shell_programs = file.extra_shell_programs;
        policy.allowed_ungated_tools = file.allowed_ungated_tools;
        if let Some(max) = file.max_write_bytes {
            policy.max_write_bytes = max;
        }
        policy.audit_chain_key =
            std::env::var("WARDEN_AUDIT_KEY").ok().filter(|k| !k.is_empty()).map(String::into_bytes);
        Ok(policy)
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn audit_db(&self) -> &Path {
        &self.audit_db
    }

    pub fn audit_chain_key(&self) -> Option<&[u8]> {
        self.audit_chain_key.as_deref()
    }

    pub fn max_write_bytes(&self) -> u64 {
        self.max_write_bytes
    }

    pub fn extra_shell_programs(&self) -> &[String] {
        &self.extra_shell_programs
    }

    pub fn with_protected_paths(mut self, paths: &[&str]) -> Self {
        self.protected_paths = paths.iter().map(PathBuf::from).collect();
        self
    }

    pub fn with_extra_shell_programs(mut self, programs: &[&str]) -> Self {
        self.extra_shell_programs = programs.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn with_allowed_ungated_tools(mut self, tools: &[&str]) -> Self {
        self.allowed_ungated_tools = tools.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn with_max_write_bytes(mut self, max: u64) -> Self {
        self.max_write_bytes = max;
        self
    }

    pub fn is_ungated_tool_allowed(&self, tool: &str) -> bool {
        self.allowed_ungated_tools.iter().any(|t| t == tool)
    }

    /// Resolves the harness-reported current directory. An empty value means
    /// the root. Anything resolving outside the pinned root is an error —
    /// the caller must deny rather than silently fall back.
    pub fn resolve_cwd(&self, cwd: &str) -> Result<PathBuf, String> {
        if cwd.is_empty() {
            return Ok(self.workspace_root.clone());
        }
        let resolved = resolve_path(&self.workspace_root, Path::new(cwd))
            .map_err(|e| format!("harness cwd {cwd:?} could not be resolved: {e}"))?;
        if resolved.starts_with(&self.workspace_root) {
            Ok(resolved)
        } else {
            Err(format!(
                "harness cwd {} is outside the pinned workspace root {}",
                resolved.display(),
                self.workspace_root.display()
            ))
        }
    }

    /// Containment check for reads (relative paths resolved against `base`).
    pub fn check_read(&self, base: &Path, path: &Path) -> CapabilityDecision {
        evaluate_containment(&self.workspace_root, base, path)
    }

    /// Containment + protected-path check for writes.
    pub fn check_write(&self, base: &Path, path: &Path) -> CapabilityDecision {
        if let denied @ CapabilityDecision::Denied { .. } = evaluate_containment(&self.workspace_root, base, path) {
            return denied;
        }
        // Containment granted, so resolution succeeds and is inside the root.
        let resolved = match resolve_path(base, path) {
            Ok(p) => p,
            Err(e) => return CapabilityDecision::Denied { reason: format!("path could not be resolved: {e}") },
        };
        let Ok(relative) = resolved.strip_prefix(&self.workspace_root) else {
            return CapabilityDecision::Denied { reason: "path is not inside the workspace root".into() };
        };
        if relative.as_os_str().is_empty() {
            return CapabilityDecision::Denied { reason: "writing the workspace root itself is not allowed".into() };
        }
        if let Some(protected) = self.protected_paths.iter().find(|p| starts_with_ci(relative, p)) {
            return CapabilityDecision::Denied {
                reason: format!(
                    "{} is under protected path '{}' (harness config, VCS internals, CI or audit data) — writes there are never granted",
                    resolved.display(),
                    protected.display()
                ),
            };
        }
        CapabilityDecision::Granted
    }
}

/// Component-wise, ASCII-case-insensitive `starts_with`: on Windows and
/// macOS `.GIT/hooks` is the same directory as `.git/hooks`.
fn starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let mut path_parts = path.components().filter(|c| !matches!(c, Component::CurDir));
    for want in prefix.components().filter(|c| !matches!(c, Component::CurDir)) {
        match path_parts.next() {
            Some(have)
                if have.as_os_str().to_string_lossy().eq_ignore_ascii_case(&want.as_os_str().to_string_lossy()) => {}
            _ => return false,
        }
    }
    true
}

/// Platform state directory, outside any project:
/// `%LOCALAPPDATA%\agent-warden\audit.redb` on Windows,
/// `$XDG_STATE_HOME/agent-warden/audit.redb` or
/// `~/.local/state/agent-warden/audit.redb` elsewhere.
pub fn default_audit_db_path() -> Result<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("LOCALAPPDATA").context("LOCALAPPDATA is not set; pass --audit-db or set WARDEN_AUDIT_DB")?
    } else if let Some(state) = var("XDG_STATE_HOME") {
        state
    } else {
        var("HOME").context("HOME is not set; pass --audit-db or set WARDEN_AUDIT_DB")?.join(".local").join("state")
    };
    Ok(base.join("agent-warden").join("audit.redb"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        _ws: tempfile::TempDir,
        _state: tempfile::TempDir,
        policy: GatePolicy,
    }

    fn fixture() -> Fixture {
        let ws = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &state.path().join("audit.redb")).unwrap();
        Fixture { _ws: ws, _state: state, policy }
    }

    #[test]
    fn audit_db_inside_workspace_is_rejected() {
        let ws = tempfile::tempdir().unwrap();
        assert!(GatePolicy::new(ws.path(), &ws.path().join(".audit/store.redb")).is_err());
    }

    #[test]
    fn protected_paths_are_denied_case_insensitively() {
        let f = fixture();
        let root = f.policy.workspace_root().to_path_buf();
        for p in [
            ".claude/settings.json",
            ".git/hooks/pre-commit",
            ".GIT/config",
            ".pi/extensions/x.ts",
            ".github/workflows/ci.yml",
            ".cargo/config.toml",
        ] {
            assert!(
                matches!(f.policy.check_write(&root, Path::new(p)), CapabilityDecision::Denied { .. }),
                "{p} should be protected"
            );
        }
        assert_eq!(f.policy.check_write(&root, Path::new("src/main.rs")), CapabilityDecision::Granted);
        assert_eq!(f.policy.check_write(&root, Path::new(".gitignore")), CapabilityDecision::Granted);
        assert_eq!(f.policy.check_write(&root, Path::new(".cargo/registry-notes.md")), CapabilityDecision::Granted);
    }

    #[test]
    fn reads_of_protected_paths_are_allowed_but_reads_outside_are_not() {
        let f = fixture();
        let root = f.policy.workspace_root().to_path_buf();
        assert_eq!(f.policy.check_read(&root, Path::new(".git/HEAD")), CapabilityDecision::Granted);
        let outside = tempfile::tempdir().unwrap();
        assert!(matches!(f.policy.check_read(&root, outside.path()), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn cwd_outside_the_pinned_root_is_rejected() {
        let f = fixture();
        assert!(f.policy.resolve_cwd("/").is_err());
        assert!(f.policy.resolve_cwd("..").is_err());
        assert_eq!(f.policy.resolve_cwd("").unwrap(), f.policy.workspace_root());
        std::fs::create_dir(f.policy.workspace_root().join("sub")).unwrap();
        assert_eq!(f.policy.resolve_cwd("sub").unwrap(), f.policy.workspace_root().join("sub"));
    }

    #[test]
    fn relative_writes_resolve_against_the_given_cwd() {
        let f = fixture();
        let sub = f.policy.workspace_root().join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(f.policy.check_write(&sub, Path::new("x.rs")), CapabilityDecision::Granted);
        assert!(matches!(f.policy.check_write(&sub, Path::new("../../x.rs")), CapabilityDecision::Denied { .. }));
        assert!(matches!(f.policy.check_write(&sub, Path::new("../.git/config")), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn args_require_a_workspace_root() {
        // WARDEN_WORKSPACE_ROOT is not set in the test environment.
        if std::env::var_os("WARDEN_WORKSPACE_ROOT").is_none() {
            assert!(GatePolicy::from_args_and_env(Vec::<String>::new()).is_err());
        }
        let ws = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let policy = GatePolicy::from_args_and_env(vec![
            "--workspace-root".to_string(),
            ws.path().display().to_string(),
            format!("--audit-db={}", state.path().join("a.redb").display()),
        ])
        .unwrap();
        assert_eq!(policy.workspace_root(), std::fs::canonicalize(ws.path()).unwrap());
        assert!(GatePolicy::from_args_and_env(vec!["--bogus".to_string()]).is_err());
    }

    #[test]
    fn config_file_inside_workspace_is_rejected_and_unknown_keys_fail() {
        let ws = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let inside = ws.path().join("gate.toml");
        std::fs::write(&inside, "").unwrap();
        let args = |cfg: &Path| {
            vec![
                format!("--workspace-root={}", ws.path().display()),
                format!("--audit-db={}", state.path().join("a.redb").display()),
                format!("--config={}", cfg.display()),
            ]
        };
        assert!(GatePolicy::from_args_and_env(args(&inside)).is_err());

        let outside = state.path().join("gate.toml");
        std::fs::write(&outside, "extra_shell_programs = [\"make\"]\nallowed_ungated_tools = [\"WebSearch\"]\n")
            .unwrap();
        let policy = GatePolicy::from_args_and_env(args(&outside)).unwrap();
        assert!(policy.is_ungated_tool_allowed("WebSearch"));
        assert_eq!(policy.extra_shell_programs(), ["make".to_string()]);

        std::fs::write(&outside, "protectd_paths = []\n").unwrap();
        assert!(GatePolicy::from_args_and_env(args(&outside)).is_err(), "typos must not be silently ignored");
    }
}
