//! Pi bridge server: a small, local, persistent HTTP server the companion
//! TS extension (`extension/pi-gate.ts`) POSTs every `tool_call` to.
//!
//! Start it with a pinned workspace root and a shared secret, e.g.
//! `WARDEN_PI_BRIDGE_TOKEN=$(openssl rand -hex 32) warden-pi-bridge --workspace-root /path/to/project`,
//! and give Pi the same `WARDEN_PI_BRIDGE_TOKEN`.
//!
//! - Refuses to start without a token of at least 32 characters: without
//!   one, any local process (including the agent's own `bash`) could query
//!   or probe the gate.
//! - Binds to 127.0.0.1 only; requests without the right
//!   `x-warden-bridge-token` header get HTTP 401 (the TS shim treats any
//!   non-200 as a block).
//! - Internal errors become `granted: false`, never an allow.

use std::io::Read;

use adapter_pi::{handle_hook, token_matches, BridgeDecision, BridgeRequest, MIN_TOKEN_LEN};
use audit::AuditStore;
use host::GatePolicy;

const DEFAULT_PORT: u16 = 8787;
const MAX_BODY_BYTES: u64 = 32 * 1024 * 1024;
const TOKEN_HEADER: &str = "x-warden-bridge-token";

fn main() -> anyhow::Result<()> {
    let policy = GatePolicy::from_args_and_env(std::env::args().skip(1))?;
    let token = std::env::var("WARDEN_PI_BRIDGE_TOKEN").unwrap_or_default();
    anyhow::ensure!(
        token.len() >= MIN_TOKEN_LEN,
        "WARDEN_PI_BRIDGE_TOKEN must be set to a random secret of at least {MIN_TOKEN_LEN} characters"
    );
    let port: u16 = std::env::var("WARDEN_PI_BRIDGE_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_PORT);

    let store =
        AuditStore::open(policy.audit_db())?.with_chain_key(policy.audit_chain_key().unwrap_or_default().to_vec());
    let server = tiny_http::Server::http(("127.0.0.1", port))
        .map_err(|e| anyhow::anyhow!("failed to bind bridge server to 127.0.0.1:{port}: {e}"))?;

    eprintln!(
        "adapter-pi bridge listening on http://127.0.0.1:{port} for workspace {}",
        policy.workspace_root().display()
    );

    for mut request in server.incoming_requests() {
        let authorised = request
            .headers()
            .iter()
            .find(|h| h.field.equiv(TOKEN_HEADER))
            .is_some_and(|h| token_matches(&token, h.value.as_str()));
        if !authorised {
            let _ = request.respond(tiny_http::Response::from_string("unauthorised").with_status_code(401));
            continue;
        }

        let mut body = String::new();
        let decision = match request.as_reader().take(MAX_BODY_BYTES).read_to_string(&mut body) {
            Ok(_) => handle_request(&body, &policy, &store),
            Err(e) => BridgeDecision::denied(format!("failed to read request body: {e}")),
        };

        let response_body = serde_json::to_string(&decision).unwrap_or_else(|_| {
            r#"{"granted":false,"reason":"adapter failed to serialize its own output"}"#.to_string()
        });
        let content_type = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
            .expect("static header name/value is always valid");
        let _ = request.respond(tiny_http::Response::from_string(response_body).with_header(content_type));
    }

    Ok(())
}

fn handle_request(body: &str, policy: &GatePolicy, store: &AuditStore) -> BridgeDecision {
    let request: BridgeRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => return BridgeDecision::denied(format!("failed to parse request JSON: {e}")),
    };
    match handle_hook(&request, policy, store) {
        Ok(decision) => decision,
        Err(e) => BridgeDecision::denied(format!("adapter error, failing closed: {e:#}")),
    }
}
