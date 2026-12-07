# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are grouped by date rather than version, since this project has not
yet cut a release.

## [Unreleased]

### 2026-12-07 — renamed to agent-warden

- **Breaking:** repository renamed `rust-agentic-sandbox` → `agent-warden`
  (GitHub redirects the old URL). Everything that carried the old name or
  its `ras` abbreviation follows:
  - binaries `ras-*` → `warden-*` (e.g. `warden-claude-pre-tool-use`);
  - env vars `RAS_*` → `WARDEN_*`, `ADAPTER_PI_BRIDGE_*` → `WARDEN_PI_BRIDGE_*`;
  - Pi bridge header `x-ras-bridge-token` → `x-warden-bridge-token`;
  - default audit log folder `…/rust-agentic-sandbox/` → `…/agent-warden/`.
    To keep an existing log: `mv ~/.local/state/rust-agentic-sandbox ~/.local/state/agent-warden`.
- README shortened to the essentials.

### 2026-12-07 — dependency majors

- wasmtime 48 → 51.0.1 (51.0.0 has RUSTSEC-2026-0648), hmac 0.12 → 0.13,
  sha2 0.10 → 0.11, redb 4 → 5; actions/checkout and
  actions/upload-artifact → v7 (SHA-pinned).
- Added `audit/tests/store_compat.rs` with a redb-4 fixture: stores written
  before the upgrade still open, their hash chain verifies, and new events
  extend the same chain.

### 2026-12-07 — post-write check, binary names, README

- **Post-write integrity check** (detective control for the check-then-write
  gap): after an approved write runs, `gate_pipeline::post_check_write`
  re-resolves the target and verifies it is still inside the workspace,
  outside protected paths, and holds the approved content (exact for full
  writes, inserted snippets for edits). Logged as
  `PostCheckPassed`/`PostCheckViolation`. Wired into every adapter:
  Claude Code `PostToolUse` (`decision: "block"` + `systemMessage`),
  Copilot CLI `postToolUse` (audit log + stderr; Copilot ignores output),
  and Pi `tool_result` (marks the result as an error). It detects; it
  cannot undo a write that already happened.
- **Breaking:** hook binaries renamed to unique names. Both adapters used to
  build `pre_tool_use`, which collided in `target/`:
  `ras-claude-pre-tool-use`, `ras-claude-post-tool-use`,
  `ras-copilot-pre-tool-use`, `ras-copilot-post-tool-use`, `ras-pi-bridge`.
- README rewritten from scratch; the Mermaid diagram is replaced by a
  hand-built SVG architecture diagram with light and dark variants
  (`docs/architecture-{light,dark}.svg`).

### 2026-12-07 — security audit fixes

**Breaking:** adapters now require an operator-pinned workspace root
(`--workspace-root` / `RAS_WORKSPACE_ROOT`) and store the audit log outside
the workspace by default; `gate_pipeline::review` and the adapters'
`handle_hook` take a `host::GatePolicy`; `Proposal::FileWrite.content` is
now `Option<String>`.

- **Critical**
  - Workspace root is pinned by the operator, never taken from the hook
    payload. The payload `cwd` is only a base for relative paths and must
    itself resolve inside the root.
  - Shell gate rewritten from a 4-entry substring denylist to a parsed,
    allowlist-based policy with per-program argument rules and path checks
    on every argument, redirection and glob match (`gate_pipeline::shell_policy`).
  - Unknown tools are denied by default in every adapter (previously
    allowed); Claude `MultiEdit`/`NotebookEdit`/`Read`/`Glob`/`Grep`/`LS`,
    Copilot `create`/`edit`/`view`, and Pi `read`/`grep`/`find`/`ls` are now gated.
  - Protected paths (`.git`, `.claude`, `.pi`, `.github`, `.audit`, …)
    can't be written, so an agent can't disable its own gate; the audit
    store moved outside the workspace and gained a hash chain (optionally
    HMAC-keyed) with `AuditStore::verify_chain`.
  - Relative paths resolve against the harness cwd (Pi `@`/`~` handled like
    Pi itself), not the gate process's cwd. Dangling symlinks are refused.
- **High**
  - Removed the WASI "dry-run" (it could never fail) in favour of real
    content checks: size limit, NUL bytes, secret material.
  - `[exclusions].targets` is now enforced; scope files reject unknown
    keys, inverted validity windows and unknown target types.
  - Verifier decides from structured `EventKind`s only (no more
    `detail.contains("present: true")`), considers only queued techniques,
    and adds `Verdict::Inconclusive`. The defender no longer reports
    "attempt was logged" as a detection (`DetectionUnsupported`).
  - Atomic Red Team fetches are pinned to a commit, technique ids are
    validated before use in URLs, and downloads are size-capped.
- **Medium**
  - `AuditStore::open` retries on lock contention (parallel hooks) and
    creates parent directories; per-subject index replaces whole-log scans.
  - Lab sandbox: engine/module compiled once per process; fuel and memory limits.
  - Pi bridge requires a shared token (constant-time compare), caps request
    size, and the TS shim uses `ctx.cwd` and a fetch timeout.
  - Not-yet-existing nested directories inside the workspace are allowed.
  - Claude Code and Copilot CLI hooks no longer answer `"allow"` on a
    grant (which bypassed the harness's own permission prompts); they now
    stay silent so those prompts still apply. `RAS_GRANT_MODE=allow`
    restores the old behaviour.
  - Fixed: Copilot `HookInput` now actually parses the documented camelCase
    payload (`toolName`/`toolArgs`), plus the snake_case aliases.
- **CI / hygiene**
  - CI runs on push to `main` as well as PRs; adds rustfmt, cargo-deny,
    caching, a Windows test job, least-privilege
    `permissions`, SHA-pinned actions, and Dependabot.
  - `cargo update` within semver clears all open RustSec vulnerabilities
    (wasmtime 48.0.0 → 48.0.11, rustls, rustls-webpki, url, webpki-roots).
  - Dual MIT/Apache-2.0 license; `rustfmt.toml`; devcontainer installs
    `wasm32-wasip1`; stale docs (CONTEXT.md status section, WASI P2
    references) updated; long narrative comments condensed (history lives
    in this file).

### 2026-08-26

- Technical debt 3/3: designed and implemented a real execution engine for
  the attack/defend lab, in two phases:
  - **Design** (`DESIGN-execution-engine.md`): live-verified research —
    WASI's own proposal list has no subprocess/exec capability at any
    phase (0-5), and the one technique actually ingested today
    (T1059/"AutoIt Script Execution") is 100% Windows PowerShell, not
    bash — grounding 3 evaluated options: a WASI-compiled shell
    interpreter (0% coverage of what's ingested today, since WASI has no
    `fork`/`exec` to invoke external binaries), an OS-level sandboxed
    subprocess (the only mechanism that could ever run real ART content,
    but not wasmtime/WASI — left as an open CONTEXT.md policy question,
    not a unilateral code change), and a synthetic self-authored proving
    technique (recommended and implemented).
  - **Implementation**: `research_agent::synthetic_proving_technique`
    (`source: "synthetic-proving"`, deliberately kept outside the real
    ingestion/allowlist path — never subject to
    `ScopeConfig::allows_source`); a real `wasmtime`/WASI-Preview-1
    execution engine (`lab_agents::sandbox`) that actually writes a fixed
    marker file inside `lab/target/`; new `EventKind::ExecutionSucceeded`/
    `ExecutionFailed`; `lab_agents::attacker` wired so only the synthetic
    technique ever executes — every real technique (T1059 included) keeps
    logging `ExecutionBlocked`, byte-for-byte unchanged (regression
    tested); `defender::check_all` made content-aware for the synthetic
    technique specifically — it checks the real marker file's on-disk
    presence/content, not just "was an event logged", which is what makes
    `Missed` genuinely reachable rather than only theoretically wired;
    `verifier::verify` updated to recognize `ExecutionSucceeded`. Both
    `Detected` and `Missed` are reachable through the real,
    non-fabricated pipeline for the first time in this project's history.
    88 → 98 tests.
  - Also fixed during the regression pass: a real display bug in
    `lab-agents`' `attacker` binary (it printed the same "no execution
    path" message regardless of what actually happened — `AttackAttempt`
    now carries the real logged outcome, not just the capability
    decision); `lab-agents/src/lib.rs`'s stale doc comment (still
    described `lab/scope.toml` as expired/unpopulated — true before PR
    #16, not since); and a wording correction in `CONTEXT.md` section 2
    and this crate's doc comment from "WASI-Preview-2" to
    "WASI-Preview-1" (the real, proven implementation).
- Re-investigated Copilot CLI's `create`/`edit` schema gap, wider than
  the prior two checks: confirmed `toolArgs` is explicitly typed
  `unknown` in GitHub's own `hooks-reference` TypeScript types — a
  stronger fact than "undocumented"; found that page's Claude-tool-name
  compatibility table maps `create` to `Write` (a name mapping, not a
  schema); confirmed `github/copilot-cli` itself contains no
  application source, only distribution/issue-tracker files; and found
  issue [copilot-cli#3349](https://github.com/github/copilot-cli/issues/3349)
  confirming this ambiguity is an acknowledged upstream gap. Conclusion
  unchanged — still not fixable — but the disclosure in
  `adapter-copilot-cli` and README is now dated and cites this stronger
  evidence instead of carrying the prior check forward unverified.
- **Added** `edit` gating for `adapter-claude-code`: reconstructs the
  full resulting file content by reading the target file and applying
  Claude Code's confirmed `old_string`/`new_string`/`replace_all`
  replacement, mirroring Claude Code's own uniqueness contract exactly
  — errors rather than guessing if `old_string` isn't unique and
  `replace_all` isn't set (#19).
- **Added** `edit` gating for `adapter-pi`: reconstructs full content
  from Pi's confirmed `path` + `edits: [{oldText, newText}]` schema
  (read straight from `src/core/tools/edit.ts`) — a genuinely different
  shape from Claude Code's, not assumed to match it. Validates
  uniqueness and non-overlap against the original file before applying
  every replacement in one pass (#19).
- Re-verified Copilot CLI's `edit` schema against its current docs —
  still undocumented, and unlike Pi there's no source repo to check
  instead since Copilot CLI is closed-source; stays an explicit,
  disclosed passthrough gap, not carried over unchecked (#19).
- Shortened README's Status section: one capability sentence, one
  known-gaps sentence, links to both `CONTEXT.md` and `CHANGELOG.md`
  (#18).

### 2026-08-24

- **Added** real path-containment enforcement in `host::evaluate`: a
  technique attempt with a target path must resolve (canonicalized,
  symlink-safe) inside a declared `[[environment.targets]]`
  local-directory entry, or is denied with a distinct reason.
- **Added** the first real (non-placeholder) `lab/scope.toml`: a
  Codespace-contained lab with no cloud account or credentials,
  declaring `lab/target/` as the sole real target and T1059 as the only
  allowed technique; and `lab/target/` itself, gitignored except for its
  explanatory `README.md` (#16).
- **Changed** `ScopeConfig`'s `account`/`network` fields to `Option` —
  genuinely absent for a scope with no cloud account, instead of
  requiring fake placeholder values (#16).
- **Fixed** `lab-agents::defender::check_all` to recognize
  `ExecutionBlocked` as a valid detection signal alongside
  `CapabilityGranted`/`CapabilityDenied` — previously, a technique
  granted but blocked at the execution stage would have been silently
  misreported as never attempted at all (#16).
- **Known limitation**: no wasmtime/WASI-P2 command-execution sandbox
  exists yet for `lab-agents::attacker` — a granted, path-clean
  technique still doesn't actually run. `verifier::verify` can currently
  only produce `Blocked` verdicts; `Detected`/`Missed` remain
  unreachable until this exists (#16).
- `adapter-copilot-cli`: real `preToolUse` hook, verified against
  Copilot CLI's live docs — flat JSON output schema, fail-closed-by-
  default exit codes (the opposite of Claude Code's model); `create`
  (file write) left ungated, no documented `toolArgs` schema exists for
  it (#14).
- `adapter-pi`: real Rust/TS bridge — Pi's extensions run in-process as
  TypeScript, not a stdin/stdout hook, so this is a persistent local
  `tiny_http` server paired with a reference-only TS extension; gates
  `bash` and `write` (the first adapter to reach `gate-pipeline`'s
  sandbox stage for a real file write) (#14).
- README: all three adapters now real, 75/75 tests, states the
  both-halves-real-end-to-end milestone plainly (#15).

### 2026-08-21

- Harness-gate, four steps in one PR: `host::gate_policy::evaluate_file_write`
  (capability check for proposed file writes); `gate-pipeline` static
  analysis (`Proposal` types + a fixed deny-pattern table for destructive
  shell commands); a real WASI sandbox dry-run (wasmtime/wasmtime-wasi,
  default-deny, scratch-dir preopen); `gate-pipeline::review()` +
  `host::gate_verdict::evaluate()` wiring over the shared audit log.
  `AuditEvent.technique_id` renamed to `subject_id` since the field is now
  shared between the lab loop and the harness gate (#10).
- README rewritten post-harness-gate; corrected the architecture diagram
  to show `host::gate_verdict` and `verifier` as independent parallel
  readers of one shared audit log, not a chain (#11).
- `adapter-claude-code`: real `PreToolUse` hook wired to `gate-pipeline`,
  fail-closed, verified against Claude Code's live hook docs — the first
  adapter to actually call `gate-pipeline` (#12).
- README: `adapter-claude-code` moves from stub to real, 56/56 tests (#13).

### 2026-08-20

- Verified every README claim against actual repo state: removed an
  aspirational stack table (every `Cargo.toml` still had empty
  `[dependencies]` at the time), stated the real branch-protection review
  count (0); trimmed to 43 lines (#3).
- Added `.devcontainer/devcontainer.json` for GitHub Codespaces
  development (#4), then added the `sshd` feature so
  `gh codespace ssh`/`logs` work (#6), then fixed a cargo registry
  volume permission error (`chown` in `postCreateCommand`) (#7).
- `research-agent`: real Atomic Red Team ingestion lands; `lab-agents`
  attacker begins (completed below) (#5).
- Completed attack/defend loop v1 end-to-end and tested: attacker
  (every attempt against `lab/scope.toml` denied via `host::evaluate`,
  fully logged), defender (detection-signal table verified against real
  `CapabilityDenied` events), verifier (real run produces
  `Verdict::Blocked` with a traceable reason; `Detected`/`Missed`
  classification proven correct via synthetic fixtures even though
  unreachable via real execution at the time) (#8).
- **Fixed** `audit::AuditStore` event-key collisions: events sharing a
  timestamp could silently overwrite each other in `redb`; fixed with a
  per-store monotonic sequence counter, caught by the synthetic-fixture
  tests for the Detected/Missed paths (#8).
- README rewritten from scratch, audited against current repo state,
  with a real/stub-annotated layout tree (#9).

### 2026-08-19

- Initial scaffold: Cargo workspace with 9 crate stubs (empty `lib.rs`,
  purpose-only doc comments, no logic), `README.md`, `CONTEXT.md`,
  `lab/scope.toml` template, `.gitignore`, CI stub.
- README polish: Mermaid architecture diagram, stack table, quickstart,
  contributing section (#1).
- **Fixed** Mermaid diagram clipping (removed `<br/>`/`<small>` HTML and
  a bare `&` in "ATT&CK" from node labels); trimmed README for
  scannability (#2).
