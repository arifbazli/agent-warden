# rust-agentic-sandbox

A trusted Rust orchestrator that puts AI coding agents and AI security agents behind the same deterministic gate: it intercepts every file write, edit, and shell command an agent proposes, runs it through a capability-scoped sandbox, and lets a non-LLM verdict engine — never the model itself — decide what happens.

## Architecture

```mermaid
flowchart TB
    CC[Claude Code] --> GP[gate-pipeline]
    CP[Copilot CLI] --> GP
    PI[Pi] --> GP
    RA[Research Agent] --> ATK[Attacker]
    ATK <--> DEF[Defender]
    GP --> AUDIT[(Audit Log)]
    ATK --> AUDIT
    DEF --> AUDIT
    AUDIT --> GV{{host::gate_verdict}}
    AUDIT --> VER{{verifier}}
```

## Status

Both halves (harness gate, attack/defend lab) are wired end to end; `cargo test --workspace` runs 124 tests (many table-driven), plus property tests for path resolution and the shell lexer.

**Harness gate** — every tool call from Claude Code, Copilot CLI and Pi goes through one shared decision path (`gate_pipeline::gate_tool_call`):

| Tool kind | Check |
|---|---|
| Shell commands | Parsed by a conservative shell lexer, then a **program allowlist** with per-program argument rules (no recursive `rm`, no forced/deleting `git push`, no `git config`/`-c`, no `find -delete/-exec`, no `cargo install/publish`, …). Interpreters, network tools and wrappers (`sh`, `python`, `curl`, `env`, `xargs`, `sudo`, …), substitutions, subshells, heredocs and brace expansion are rejected. Every path argument and redirection target is checked, including real glob expansion. |
| File writes/edits | Path must resolve (symlinks, `..`, not-yet-existing directories) inside the pinned workspace root and outside the **protected paths** (`.git`, `.claude`, `.pi`, `.copilot`, `.github`, `.vscode`, `.idea`, `.devcontainer`, `.audit`, `.cargo/config*`, `.envrc`). Reconstructed content must pass size, binary and secret-material checks. |
| File reads/searches | Path must resolve inside the workspace root. |
| Anything else (`WebFetch`, MCP tools, new tools, …) | **Denied** unless the operator lists it in `allowed_ungated_tools`. |

**Lab** — a real `wasmtime`/WASI Preview 1 execution engine (fuel- and memory-limited) runs a synthetic proving technique, so the verifier can produce `Detected`/`Missed`; real Atomic Red Team techniques (fetched from a pinned commit) are still `Blocked` at execution. Techniques without a real detector get an explicit `Inconclusive` verdict rather than a circular "detected".

**Known gaps / residual risks**
- Copilot CLI's hook reference still types `toolArgs` as `unknown` for file tools ([copilot-cli#3349](https://github.com/github/copilot-cli/issues/3349)). They are gated when a `path`/`file_path` is present and denied otherwise.
- Checks run before the harness performs the action, so the filesystem can change in between (TOCTOU). Symlink creation (`ln`) is not on the shell allowlist, which narrows this, but only performing writes inside the broker would close it.
- Allowed build tools (`cargo build/test/run`) execute workspace code by design.
- No execution path for real lab techniques yet — see [DESIGN-execution-engine.md](./DESIGN-execution-engine.md).

Full policy: [CONTEXT.md](./CONTEXT.md). Full history: [CHANGELOG.md](./CHANGELOG.md).

## Quickstart

Development happens in **GitHub Codespaces** (Code → Codespaces → Create codespace on `main`); the devcontainer installs clippy, rustfmt and the `wasm32-wasip1` target. Locally you need a C linker and `rustup target add wasm32-wasip1`.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

## Configuring the gate

The gate **never** takes the workspace root from the agent's hook payload. It is pinned by the operator, in order of precedence: a command-line flag, an environment variable, or a config file.

| Setting | Flag | Env var | Default |
|---|---|---|---|
| Workspace root (required) | `--workspace-root` | `RAS_WORKSPACE_ROOT` | none — the gate denies everything until set |
| Config file (optional) | `--config` | `RAS_GATE_CONFIG` | none |
| Audit database | `--audit-db` | `RAS_AUDIT_DB` | `$XDG_STATE_HOME`/`~/.local/state`/`%LOCALAPPDATA%` → `rust-agentic-sandbox/audit.redb` |
| Audit HMAC key (optional) | — | `RAS_AUDIT_KEY` | unkeyed SHA-256 chain |
| Answer explicit "allow" (optional) | — | `RAS_GRANT_MODE=allow` | defer to the harness's own prompts |

The audit database and config file must live **outside** the workspace, or the gate refuses to start. Example config (`~/.config/rust-agentic-sandbox/gate.toml`; unknown keys are an error):

```toml
extra_shell_programs = ["make", "npm"]   # args are still path-checked
allowed_ungated_tools = ["WebSearch"]    # tools allowed without any check
extra_protected_paths = ["deploy/"]      # added to the defaults
max_write_bytes = 5242880
```

**Claude Code** (`.claude/settings.json` — itself a protected path):

```json
{ "hooks": { "PreToolUse": [ { "matcher": "*", "hooks": [ { "type": "command",
  "command": "pre_tool_use --workspace-root \"$CLAUDE_PROJECT_DIR\"" } ] } ] } }
```

**Copilot CLI**: run `pre_tool_use` from `adapter-copilot-cli` as the `preToolUse` hook, with `--workspace-root`.

**Pi**: start the bridge with a shared secret, and install `crates/adapters/pi/extension/pi-gate.ts` into `~/.pi/agent/extensions/`:

```bash
export ADAPTER_PI_BRIDGE_TOKEN=$(openssl rand -hex 32)
pi_bridge --workspace-root /path/to/project &
pi
```

On approval, the Claude Code and Copilot CLI hooks print nothing and exit 0, so each harness's own permission rules and prompts still apply (the Pi extension likewise returns "no opinion"). Set `RAS_GRANT_MODE=allow` to make the hooks answer an explicit `"allow"`, which skips those prompts.

Every adapter fails closed: a missing configuration, unparseable payload, audit-store error or unreachable bridge results in a deny.

## Contributing

Feature branch + PR against `main`. Required CI: `rustfmt`, `clippy -D warnings`, `cargo test` (Linux; Windows runs non-blocking for now), and `cargo deny` (RustSec advisories, licenses, sources). Third-party actions are pinned to commit SHAs and kept current by Dependabot. No force-push or deletion on `main`.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
