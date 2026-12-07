# rust-agentic-sandbox

[![CI](https://github.com/arifbazli/rust-agentic-sandbox/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/arifbazli/rust-agentic-sandbox/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**A deterministic security gate for AI coding agents, and a scoped attack/defend lab, in Rust.**

Every file write, edit, read and shell command that Claude Code, GitHub Copilot CLI or Pi proposes is checked by plain Rust code before it runs, and every decision is written to a tamper-evident audit log. No language model is ever asked whether something is safe.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="Architecture: Claude Code, Copilot CLI and Pi send every action to the harness gate (shell policy, path policy, content checks, post-write check), which returns allow or deny. The trusted core holds the pinned policy and verdict engine; every step writes evidence to a hash-chained audit store. The attack/defend lab (research-agent, attacker, defender, verifier) logs there too." width="100%" src="docs/architecture-light.svg">
</picture>

## Contents

- [Why](#why)
- [How a tool call is decided](#how-a-tool-call-is-decided)
- [What the gate checks](#what-the-gate-checks)
- [The attack/defend lab](#the-attackdefend-lab)
- [Getting started](#getting-started)
- [Connecting your agent](#connecting-your-agent)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Repository layout](#repository-layout)
- [Development](#development)
- [License](#license)

## Why

Coding agents act on your machine with your permissions. Permission prompts get clicked through, and asking a model to judge whether a command is safe just moves the risk around. This project puts a small, auditable, rule-based gate between the agent and your system:

- **Deterministic.** Allow and deny come from Rust code you can read and test, never from a model ([CONTEXT.md §1](CONTEXT.md#1-verdict-authority)).
- **Default-deny.** Unknown tools, programs and paths are refused ([§2](CONTEXT.md#2-capability-default-deny)).
- **The same rules for every agent.** All three adapters share one decision path ([§7](CONTEXT.md#7-harness-adapter-parity)).
- **Evidence, not vibes.** Every decision is logged in full to a hash-chained store ([§5](CONTEXT.md#5-deterministic-instrumentation)).

## How a tool call is decided

1. The agent proposes a tool call, and its harness runs a hook (Claude Code, Copilot CLI) or an extension (Pi).
2. The **adapter** turns the harness-specific payload into a common proposal. It changes the format, never the rules.
3. **gate-pipeline** checks the proposal and logs evidence for each stage.
4. **host** reads that evidence and returns *allow* or *deny*. Any error, missing configuration or unreachable component counts as a deny.
5. On *allow*, the hook stays silent so the harness's own permission prompts still apply. On *deny*, the agent gets the exact reason.
6. After a write runs, a **post-write check** confirms the file landed inside the workspace with the approved content, and flags it if not.

## What the gate checks

| Proposal | Checks |
|---|---|
| **Shell command** | Parsed by a conservative shell lexer. Command substitution, subshells, heredocs, process substitution and brace expansion are rejected. Only allowlisted programs run, each with its own argument rules: no recursive `rm`, no forced or deleting `git push`, no `git config` / `git -c`, no `find -delete` / `-exec`, no `cargo install` / `publish`. Every path argument, redirect and glob match is path-checked, and `cd` is tracked. |
| **File write / edit** | The path must resolve (following symlinks and `..`, including directories that don't exist yet) inside the pinned workspace root, and outside the protected paths. The full resulting content is rebuilt for edits and checked for size, binary data and secret material. |
| **File read / search** | The path must resolve inside the workspace root. |
| **After a write** | The target is re-resolved and its content compared with what was approved. This catches writes redirected by a symlink swap between check and write. |
| **Anything else** | Denied (web fetches, MCP tools, new tools, …) unless you list the tool in `allowed_ungated_tools`. |

**Protected paths** can never be written. They hold the harness configuration, VCS internals, CI and audit data, so writing them would let an agent disable its own gate:
`.git` `.claude` `.pi` `.copilot` `.github` `.vscode` `.idea` `.devcontainer` `.audit` `.cargo/config(.toml)` `.envrc`

**Default shell allowlist.** Common read-only tools (`ls`, `cat`, `grep`, `rg`, `find`, `head`, `diff`, `jq`, …), file tools (`mkdir`, `touch`, `cp`, `mv`, `rm`, `tee`, …), plus `git` and `cargo` with rule sets. Interpreters, network tools and command wrappers (`sh`, `bash`, `python`, `node`, `curl`, `env`, `xargs`, `sudo`, `eval`, …) are not on it. Add programs with `extra_shell_programs`, and keep in mind that each interpreter you add can run anything.

## The attack/defend lab

A separate pipeline exercises **known, published** techniques against an environment that you declare and own:

| Stage | Role |
|---|---|
| `research-agent` | Ingests Atomic Red Team definitions from a **pinned commit**. It accepts only allowlisted sources and validated technique IDs. |
| `attacker` | Runs techniques inside a wasmtime/WASI sandbox with fuel and memory limits. What it can reach comes only from `lab/scope.toml`, and the scope rules are enforced in code, not by prompting. |
| `defender` | Checks real post-conditions. Techniques with no detector are recorded as *unsupported*, never counted as detected. |
| `verifier` | Turns the logged evidence into a verdict: `Detected`, `Missed`, `Blocked` or `Inconclusive`. |

Today only a synthetic proving technique actually executes. Real Atomic Red Team techniques are native shell commands that WASI can't run as-is, so they are logged and `Blocked`. See [DESIGN-execution-engine.md](DESIGN-execution-engine.md). A scheduled workflow (`lab-loop.yml`) runs the whole chain daily.

## Getting started

**GitHub Codespaces (recommended).** Click *Code → Codespaces → Create codespace on `main`*. The devcontainer installs Rust, clippy, rustfmt and the `wasm32-wasip1` target, and nothing is installed on your machine.

**Locally** you need Rust (stable), a C toolchain, and the WASI target:

```bash
rustup target add wasm32-wasip1
cargo build --release --workspace
cargo test --workspace
```

The gate binaries end up in `target/release/`:

| Binary | Used by |
|---|---|
| `ras-claude-pre-tool-use`, `ras-claude-post-tool-use` | Claude Code hooks |
| `ras-copilot-pre-tool-use`, `ras-copilot-post-tool-use` | Copilot CLI hooks |
| `ras-pi-bridge` + [`pi-gate.ts`](crates/adapters/pi/extension/pi-gate.ts) | Pi extension |

## Connecting your agent

Every binary needs the **workspace root** (see [Configuration](#configuration)). Without it, they deny everything.

### Claude Code

In `.claude/settings.json`. This file is itself a protected path, so the agent can't edit it:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [
        { "type": "command", "command": "ras-claude-pre-tool-use --workspace-root \"$CLAUDE_PROJECT_DIR\"" } ] }
    ],
    "PostToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [
        { "type": "command", "command": "ras-claude-post-tool-use --workspace-root \"$CLAUDE_PROJECT_DIR\"" } ] }
    ]
  }
}
```

### GitHub Copilot CLI

Register `ras-copilot-pre-tool-use` as the `preToolUse` hook and `ras-copilot-post-tool-use` as the `postToolUse` hook, both with `--workspace-root <project>` (see GitHub's [hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)). Copilot ignores `postToolUse` output, so post-write violations go to the audit log and stderr.

### Pi

```bash
export ADAPTER_PI_BRIDGE_TOKEN=$(openssl rand -hex 32)   # shared secret, at least 32 characters
ras-pi-bridge --workspace-root /path/to/project &
cp crates/adapters/pi/extension/pi-gate.ts ~/.pi/agent/extensions/
pi
```

The extension gates `tool_call` and re-checks writes in `tool_result`. If the bridge is down, the token is wrong, or a request times out, the tool call is blocked.

## Configuration

Settings come from the person who runs the gate, never from the agent's payload. Precedence: **flag > environment variable > config file > default**.

| Setting | Flag | Environment | Default |
|---|---|---|---|
| Workspace root (**required**) | `--workspace-root` | `RAS_WORKSPACE_ROOT` | none: everything is denied |
| Config file | `--config` | `RAS_GATE_CONFIG` | none |
| Audit database | `--audit-db` | `RAS_AUDIT_DB` | `~/.local/state/rust-agentic-sandbox/audit.redb` (`%LOCALAPPDATA%` on Windows) |
| Audit HMAC key | — | `RAS_AUDIT_KEY` | none (plain SHA-256 chain) |
| Answer an explicit "allow" | — | `RAS_GRANT_MODE=allow` | off: the hook stays silent so harness prompts still apply |
| Pi bridge secret / port | — | `ADAPTER_PI_BRIDGE_TOKEN` / `ADAPTER_PI_BRIDGE_PORT` | required / `8787` |

The audit database and the config file must live **outside** the workspace, or the gate refuses to start. Unknown keys in the config file are an error:

```toml
# ~/.config/rust-agentic-sandbox/gate.toml
extra_shell_programs  = ["make", "npm"]    # arguments are still path-checked
allowed_ungated_tools = ["WebSearch"]      # allowed without any check
extra_protected_paths = ["deploy/"]        # added to the defaults
max_write_bytes       = 5242880
```

## Security model

**Guaranteed by the design**
- The workspace root and policy can't be changed by the agent: they come from operator-controlled flags, environment and files outside the workspace.
- The agent can't disable the gate or rewrite its evidence through the gated tools: harness configs, `.git`, CI and audit data are protected, and the audit store is hash-chained (HMAC-keyed if `RAS_AUDIT_KEY` is set).
- Every failure mode denies.

**Residual risks (known and accepted)**
- **Check-then-write gap.** Checks run before the harness acts, so the filesystem can change in between. `ln` isn't on the shell allowlist, and the post-write check detects writes that landed elsewhere, but it can't undo them, and a swap that is reverted before the check runs goes unnoticed.
- **Build tools run code.** `cargo build`, `cargo test` and `cargo run` execute workspace code by design.
- **Copilot file tools.** Their argument format is undocumented upstream ([copilot-cli#3349](https://github.com/github/copilot-cli/issues/3349)). They are checked when a `path` is present and denied otherwise.

Full policy: [CONTEXT.md](CONTEXT.md). Change history: [CHANGELOG.md](CHANGELOG.md).

## Repository layout

| Crate | Responsibility |
|---|---|
| [`host`](crates/host) | Trusted core: `GatePolicy`, path resolution, the lab scope broker, the gate verdict engine |
| [`gate-pipeline`](crates/gate-pipeline) | Shell policy, path and content checks, post-write check, shared adapter decision path |
| [`audit`](crates/audit) | Append-only redb store with a subject index and hash chain |
| [`adapters/claude-code`](crates/adapters/claude-code), [`copilot-cli`](crates/adapters/copilot-cli), [`pi`](crates/adapters/pi) | Harness payload translation and hook binaries |
| [`research-agent`](crates/research-agent) | Pinned Atomic Red Team ingestion |
| [`lab-agents`](crates/lab-agents) | Attacker (WASI sandbox) and defender |
| [`verifier`](crates/verifier) | Lab verdicts from structured evidence |

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check            # advisories, licenses, sources
```

CI runs all of the above on Linux and Windows for every pull request and every push to `main`. Third-party actions are pinned to commit SHAs and kept current by Dependabot. Work on a feature branch and open a pull request against `main`.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
