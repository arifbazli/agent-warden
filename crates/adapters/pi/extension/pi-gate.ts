/**
 * Pi extension: TypeScript counterpart to `adapter-pi`'s Rust bridge
 * (`src/bin/pi_bridge.rs`). Not part of the Cargo build.
 *
 * Install: copy into `~/.pi/agent/extensions/` (a *user-level* location —
 * project-local `.pi/` is a protected path the agent can't write, but keep
 * the gate itself out of the workspace anyway), then start the bridge:
 *
 *   export ADAPTER_PI_BRIDGE_TOKEN=$(openssl rand -hex 32)
 *   ras-pi-bridge --workspace-root /path/to/project &
 *   pi
 *
 * Every call is gated (unknown tools are denied by the bridge, not here),
 * and every failure mode — bridge down, wrong token, timeout, bad
 * response — blocks the tool call.
 *
 * After a `write`/`edit` runs, `tool_result` asks the bridge to re-check
 * the file (did it land inside the workspace, with the approved content?).
 * A violation — or a failed check — marks the result as an error with a
 * warning so the agent stops. It detects; it cannot undo the write.
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const POST_CHECKED_TOOLS = new Set(["write", "edit"]);
const TIMEOUT_MS = Number(process.env.ADAPTER_PI_BRIDGE_TIMEOUT_MS ?? 15_000);

export default function (pi: ExtensionAPI) {
	const bridgeUrl = process.env.ADAPTER_PI_BRIDGE_URL ?? "http://127.0.0.1:8787/";
	const token = process.env.ADAPTER_PI_BRIDGE_TOKEN ?? "";

	/** Asks the bridge; any failure is reported as `granted: false`. */
	async function ask(phase: "pre" | "post", toolName: string, input: unknown, cwd: string) {
		if (!token) return { granted: false, reason: "adapter-pi: ADAPTER_PI_BRIDGE_TOKEN is not set" };
		try {
			const response = await fetch(bridgeUrl, {
				method: "POST",
				headers: { "Content-Type": "application/json", "x-ras-bridge-token": token },
				body: JSON.stringify({ toolName, input, cwd, phase }),
				signal: AbortSignal.timeout(TIMEOUT_MS),
			});
			if (!response.ok) return { granted: false, reason: `adapter-pi bridge returned HTTP ${response.status}` };
			const decision = (await response.json()) as { granted?: unknown; reason?: unknown };
			return { granted: decision.granted === true, reason: String(decision.reason ?? "denied by adapter-pi") };
		} catch (err) {
			return { granted: false, reason: `adapter-pi bridge unreachable or timed out: ${err}` };
		}
	}

	pi.on("tool_call", async (event, ctx) => {
		const decision = await ask("pre", event.toolName, event.input, ctx.cwd);
		return decision.granted ? undefined : { block: true, reason: decision.reason };
	});

	pi.on("tool_result", async (event, ctx) => {
		if (event.isError || !POST_CHECKED_TOOLS.has(event.toolName)) return undefined;
		const check = await ask("post", event.toolName, event.input, ctx.cwd);
		if (check.granted) return undefined;
		return {
			isError: true,
			content: [
				...event.content,
				{ type: "text", text: `rust-agentic-sandbox post-write check FAILED: ${check.reason}. Stop and tell the user; do not retry.` },
			],
		};
	});
}
