/**
 * Pi extension: TypeScript counterpart to `adapter-pi`'s Rust bridge
 * (`src/bin/pi_bridge.rs`). Not part of the Cargo build.
 *
 * Install: copy into `~/.pi/agent/extensions/` (a *user-level* location —
 * project-local `.pi/` is a protected path the agent can't write, but keep
 * the gate itself out of the workspace anyway), then start the bridge:
 *
 *   export ADAPTER_PI_BRIDGE_TOKEN=$(openssl rand -hex 32)
 *   pi_bridge --workspace-root /path/to/project &
 *   pi
 *
 * Every call is gated (unknown tools are denied by the bridge, not here),
 * and every failure mode — bridge down, wrong token, timeout, bad
 * response — blocks the tool call.
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const TIMEOUT_MS = Number(process.env.ADAPTER_PI_BRIDGE_TIMEOUT_MS ?? 15_000);

export default function (pi: ExtensionAPI) {
	const bridgeUrl = process.env.ADAPTER_PI_BRIDGE_URL ?? "http://127.0.0.1:8787/";
	const token = process.env.ADAPTER_PI_BRIDGE_TOKEN ?? "";

	pi.on("tool_call", async (event, ctx) => {
		if (!token) {
			return { block: true, reason: "adapter-pi: ADAPTER_PI_BRIDGE_TOKEN is not set" };
		}

		try {
			const response = await fetch(bridgeUrl, {
				method: "POST",
				headers: { "Content-Type": "application/json", "x-ras-bridge-token": token },
				body: JSON.stringify({ toolName: event.toolName, input: event.input, cwd: ctx.cwd }),
				signal: AbortSignal.timeout(TIMEOUT_MS),
			});
			if (!response.ok) {
				return { block: true, reason: `adapter-pi bridge returned HTTP ${response.status}` };
			}
			const decision = (await response.json()) as { granted?: unknown; reason?: unknown };
			if (decision.granted === true) return undefined;
			return { block: true, reason: String(decision.reason ?? "denied by adapter-pi") };
		} catch (err) {
			return { block: true, reason: `adapter-pi bridge unreachable or timed out: ${err}` };
		}
	});
}
