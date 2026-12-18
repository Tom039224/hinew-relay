//! HTTP surface: OAuth, the protected MCP endpoint, and the hi.new webhook.

use crate::mcp::HiNewMcp;
use crate::oauth::{self, AuthState};
use crate::relay::Relay;
use crate::util::ct_eq;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Router, middleware};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const WEBHOOK_BODY_LIMIT: usize = 4 * 1024;
const REQUEST_BODY_LIMIT: usize = 256 * 1024;

#[derive(Clone)]
struct HookState {
    relay: Arc<Relay>,
    secret: Arc<String>,
}

pub fn build(
    relay: Arc<Relay>,
    auth: Arc<AuthState>,
    webhook_secret: String,
    allowed_hosts: Vec<String>,
    cancel: CancellationToken,
) -> Router {
    let mcp_relay = relay.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(HiNewMcp::new(mcp_relay.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts)
            // Stateless: tools keep no per-session state and restarts don't break clients.
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_cancellation_token(cancel.child_token()),
    );
    let protected = Router::new()
        .route_service("/mcp", mcp)
        .route_layer(middleware::from_fn_with_state(auth.clone(), oauth::require_bearer));
    let hooks = Router::new()
        .route("/hooks/hinew", post(webhook))
        .layer(DefaultBodyLimit::max(WEBHOOK_BODY_LIMIT))
        .with_state(HookState { relay, secret: Arc::new(webhook_secret) });

    Router::new()
        .merge(oauth::router(auth))
        .merge(protected)
        .merge(hooks)
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(REQUEST_BODY_LIMIT))
}

/// hi.new sends `{"event":"inbox.new","to":…,"unread":N}` with the private header we
/// registered. The payload is never read or trusted: it only triggers a fetch.
async fn webhook(State(s): State<HookState>, headers: HeaderMap) -> StatusCode {
    let presented = oauth::bearer(&headers).unwrap_or("");
    if !ct_eq(presented, &s.secret) {
        tracing::warn!("webhook rejected: bad secret");
        return StatusCode::UNAUTHORIZED;
    }
    s.relay.request_sync();
    StatusCode::ACCEPTED
}
