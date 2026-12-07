# agent-warden

[![CI](https://github.com/arifbazli/agent-warden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/arifbazli/agent-warden/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**A deterministic security gate for AI coding agents, written in Rust.** Every write, edit, read and shell command proposed by Claude Code, Copilot CLI or Pi is checked by plain Rust rules before it runs. No LLM ever decides, and every decision is logged to a tamper-evident audit log.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="Architecture: agents send every action to the harness gate (shell policy, path policy, content checks, post-write check), which returns allow or deny. The trusted core holds the pinned policy and verdict engine; everything is logged to a hash-chained audit store. An attack/defend lab logs there too." src="docs/architecture-light.svg" width="100%">
</picture>

## What it checks

- **Shell commands.** The command is parsed, then only allowlisted programs with per-argument rules can run (for example: no `rm -r`, no forced `git push`, no `curl | sh`). Every path in the command is checked.
- **File writes.** The target must resolve inside the workspace and outside protected paths (`.git`, `.claude`, `.github`, …). The content is checked for size, binary data and secrets.
- **After a write.** The file is checked again to confirm it landed where it was approved, with the approved content.
- **Anything unknown is denied.** That covers unknown tools, programs and paths, and any error.

A separate **attack/defend lab** runs pinned Atomic Red Team techniques in a WASI sandbox and logs Detected, Missed, Blocked or Inconclusive verdicts.

## Quick start

```bash
rustup target add wasm32-wasip1
cargo build --release          # or open the repo in GitHub Codespaces
```

**Claude Code** (`.claude/settings.json`):

```json
{ "hooks": {
  "PreToolUse":  [{ "matcher": "*", "hooks": [{ "type": "command",
    "command": "warden-claude-pre-tool-use --workspace-root \"$CLAUDE_PROJECT_DIR\"" }] }],
  "PostToolUse": [{ "matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [{ "type": "command",
    "command": "warden-claude-post-tool-use --workspace-root \"$CLAUDE_PROJECT_DIR\"" }] }]
} }
```

**Copilot CLI:** set `warden-copilot-pre-tool-use` / `warden-copilot-post-tool-use` as the `preToolUse` / `postToolUse` hooks.

**Pi:** run `WARDEN_PI_BRIDGE_TOKEN=$(openssl rand -hex 32) warden-pi-bridge --workspace-root .` and copy [`pi-gate.ts`](crates/adapters/pi/extension/pi-gate.ts) into `~/.pi/agent/extensions/`.

## Configuration

| Setting | Flag / env | Default |
|---|---|---|
| Workspace root (required) | `--workspace-root` / `WARDEN_WORKSPACE_ROOT` | none, so everything is denied |
| Config file | `--config` / `WARDEN_GATE_CONFIG` | none |
| Audit log | `--audit-db` / `WARDEN_AUDIT_DB` | `~/.local/state/agent-warden/audit.redb` |
| Audit HMAC key | `WARDEN_AUDIT_KEY` | none |
| Answer "allow" instead of deferring to the harness prompt | `WARDEN_GRANT_MODE=allow` | off |

Optional config file (it must live outside the workspace):

```toml
extra_shell_programs  = ["make", "npm"]
allowed_ungated_tools = ["WebSearch"]
extra_protected_paths = ["deploy/"]
```

## Limits

Checks run before the harness acts. The post-write check *detects* a file that was redirected in between, but it can't undo it. Allowed build tools (`cargo test`) run project code by design. See [CONTEXT.md](CONTEXT.md) for the full policy and [CHANGELOG.md](CHANGELOG.md) for history.

## Development

```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```

CI runs these checks plus `cargo deny` on Linux and Windows.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
