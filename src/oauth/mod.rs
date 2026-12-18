//! Minimal single-owner OAuth 2.1 authorization server for the MCP endpoint:
//! RFC 9728 / RFC 8414 metadata, RFC 7591 dynamic registration, PKCE S256,
//! rotating refresh tokens, and an owner passphrase on the approval page.

mod page;
pub mod store;

use crate::util::now_secs;
use argon2::password_hash::PasswordVerifier;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::{Arc, Mutex};
use store::{CodeGrant, OAuthStore, RefreshError, SCOPE};

const MAX_FAILURES: usize = 5;
const LOCKOUT_SECS: i64 = 15 * 60;
const MAX_REDIRECT_URIS: usize = 5;
const MAX_PASSWORD_BYTES: usize = 256;

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// RFC 7636: 43-128 characters from the unreserved set.
fn valid_pkce_value(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

pub struct AuthState {
    pub store: OAuthStore,
    pub issuer: String,
    pub resource: String,
    pub handle: String,
    pub allowed_redirects: Vec<String>,
    pub max_clients: i64,
    pub password_hash: String,
    failures: Mutex<Vec<i64>>,
    register_limit: RateLimit,
    token_limit: RateLimit,
    approve_limit: RateLimit,
    /// One passphrase check at a time: bounds argon2 memory and makes the lockout exact.
    verify_gate: tokio::sync::Semaphore,
}

/// Fixed-window counter shared by all callers of one endpoint (single-owner server).
struct RateLimit {
    per_window: u32,
    window_secs: i64,
    state: Mutex<(i64, u32)>,
}

impl RateLimit {
    fn new(per_window: u32, window_secs: i64) -> Self {
        Self { per_window, window_secs, state: Mutex::new((0, 0)) }
    }

    fn allow(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let window = now_secs() / self.window_secs;
        if s.0 != window {
            *s = (window, 0);
        }
        s.1 += 1;
        s.1 <= self.per_window
    }
}

impl AuthState {
    pub fn new(
        store: OAuthStore,
        issuer: String,
        resource: String,
        handle: String,
        allowed_redirects: Vec<String>,
        max_clients: i64,
        password_hash: String,
    ) -> Self {
        Self {
            store,
            issuer,
            resource,
            handle,
            allowed_redirects,
            max_clients,
            password_hash,
            failures: Mutex::new(Vec::new()),
            register_limit: RateLimit::new(10, 3600),
            token_limit: RateLimit::new(120, 60),
            approve_limit: RateLimit::new(30, 60),
            verify_gate: tokio::sync::Semaphore::new(1),
        }
    }

    fn locked_out(&self) -> bool {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_secs();
        f.retain(|t| now - t < LOCKOUT_SECS);
        f.len() >= MAX_FAILURES
    }

    fn record_failure(&self) {
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).push(now_secs());
    }

    fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource", self.issuer)
    }
}

type Shared = Arc<AuthState>;

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(resource_metadata))
        .route("/.well-known/oauth-authorization-server", get(server_metadata))
        .route("/register", post(register))
        .route("/authorize", get(authorize_page).post(authorize_submit))
        .route("/token", post(token))
        .with_state(state)
}

async fn resource_metadata(State(s): State<Shared>) -> Response {
    Json(json!({
        "resource": s.resource,
        "authorization_servers": [s.issuer],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

async fn server_metadata(State(s): State<Shared>) -> Response {
    Json(json!({
        "issuer": s.issuer,
        "authorization_endpoint": format!("{}/authorize", s.issuer),
        "token_endpoint": format!("{}/token", s.issuer),
        "registration_endpoint": format!("{}/register", s.issuer),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
    }))
    .into_response()
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut r = (status, Json(json!({ "error": error, "error_description": description })))
        .into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

async fn register(State(s): State<Shared>, Json(req): Json<RegisterRequest>) -> Response {
    if !s.register_limit.allow() {
        return oauth_error(StatusCode::TOO_MANY_REQUESTS, "slow_down", "too many requests");
    }
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "redirect_uris required");
    }
    if let Some(bad) = req.redirect_uris.iter().find(|u| !s.allowed_redirects.contains(u)) {
        tracing::warn!(redirect = ?truncate(bad, 200), "rejected client registration");
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "redirect_uri not allowed");
    }
    if req.token_endpoint_auth_method.as_deref().is_some_and(|m| m != "none") {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "only public clients (none)");
    }
    let name = req
        .client_name
        .as_deref()
        .map(|n| n.chars().filter(|c| !c.is_control()).take(100).collect::<String>());
    match s.store.register_client(name.as_deref(), &req.redirect_uris, s.max_clients) {
        Ok(Some(c)) => {
            tracing::info!(client = %c.client_id, name = ?c.client_name, "registered OAuth client");
            (
                StatusCode::CREATED,
                Json(json!({
                    "client_id": c.client_id,
                    "client_id_issued_at": now_secs(),
                    "client_name": c.client_name,
                    "redirect_uris": c.redirect_uris,
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })),
            )
                .into_response()
        }
        Ok(None) => oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "client limit reached"),
        Err(e) => internal(e),
    }
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

#[derive(Deserialize)]
struct AuthorizeForm {
    #[serde(flatten)]
    params: AuthorizeParams,
    password: String,
}

enum Checked {
    /// Show this page; never redirect to an unverified URI.
    Page(StatusCode, String),
    /// Redirect back to the client with an error.
    Redirect(String),
    Ok { client_name: Option<String>, redirect_uri: String },
}

fn check_authorize(s: &AuthState, p: &AuthorizeParams) -> Checked {
    let Some(client_id) = p.client_id.as_deref() else {
        return Checked::Page(StatusCode::BAD_REQUEST, page::error_page("client_id がありません"));
    };
    let client = match s.store.client(client_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Checked::Page(StatusCode::BAD_REQUEST, page::error_page("未登録のクライアントです"));
        }
        Err(_) => return Checked::Page(StatusCode::INTERNAL_SERVER_ERROR, page::error_page("内部エラー")),
    };
    let redirect_uri = match p.redirect_uri.as_deref() {
        Some(r) if client.redirect_uris.iter().any(|u| u == r) => r.to_string(),
        _ => {
            return Checked::Page(StatusCode::BAD_REQUEST, page::error_page("redirect_uri が登録内容と一致しません"));
        }
    };
    let fail = |code: &str| Checked::Redirect(error_redirect(&redirect_uri, code, p.state.as_deref(), &s.issuer));
    if p.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type");
    }
    if p.code_challenge.as_deref().is_none_or(|c| !valid_pkce_value(c))
        || p.code_challenge_method.as_deref() != Some("S256")
    {
        return fail("invalid_request");
    }
    if let Some(r) = p.resource.as_deref() {
        let r = r.trim_end_matches('/');
        if r != s.resource && r != s.issuer {
            return fail("invalid_target");
        }
    }
    Checked::Ok { client_name: client.client_name, redirect_uri }
}

fn with_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut url = url::Url::parse(base).expect("registered redirect URIs are valid URLs");
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
    }
    url.to_string()
}

fn error_redirect(redirect: &str, error: &str, state: Option<&str>, issuer: &str) -> String {
    let mut pairs = vec![("error", error), ("iss", issuer)];
    if let Some(st) = state {
        pairs.push(("state", st));
    }
    with_query(redirect, &pairs)
}

fn html(s: &AuthState, status: StatusCode, body: String) -> Response {
    let mut r = (status, Html(body)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    // form-action also governs the redirect after submit, so list the client callbacks.
    let callbacks: Vec<String> = s
        .allowed_redirects
        .iter()
        .filter_map(|u| url::Url::parse(u).ok())
        .map(|u| u.origin().ascii_serialization())
        .collect();
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self' {}",
        callbacks.join(" ")
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

async fn authorize_page(State(s): State<Shared>, Query(p): Query<AuthorizeParams>) -> Response {
    match check_authorize(&s, &p) {
        Checked::Page(status, body) => html(&s, status, body),
        Checked::Redirect(url) => Redirect::to(&url).into_response(),
        Checked::Ok { client_name, .. } => {
            html(&s, StatusCode::OK, page::approval(&p, client_name.as_deref(), &s.handle, None))
        }
    }
}

async fn authorize_submit(State(s): State<Shared>, Form(f): Form<AuthorizeForm>) -> Response {
    let p = f.params;
    let (client_name, redirect_uri) = match check_authorize(&s, &p) {
        Checked::Page(status, body) => return html(&s, status, body),
        Checked::Redirect(url) => return Redirect::to(&url).into_response(),
        Checked::Ok { client_name, redirect_uri } => (client_name, redirect_uri),
    };
    let retry = |msg: &str| {
        html(&s, StatusCode::UNAUTHORIZED, page::approval(&p, client_name.as_deref(), &s.handle, Some(msg)))
    };
    const LOCKED: &str = "失敗が続いたため一時的にロックしています。15 分後に再試行してください。";
    if !s.approve_limit.allow() || f.password.len() > MAX_PASSWORD_BYTES {
        return retry("リクエストが多すぎます。しばらく待って再試行してください。");
    }
    let Ok(_permit) = s.verify_gate.acquire().await else {
        return retry(LOCKED);
    };
    // Checked under the gate, so concurrent attempts cannot slip past the lockout.
    if s.locked_out() {
        return retry(LOCKED);
    }
    let hash = s.password_hash.clone();
    let ok = tokio::task::spawn_blocking(move || verify_password(&hash, &f.password))
        .await
        .unwrap_or(false);
    if !ok {
        s.record_failure();
        tracing::warn!("owner passphrase rejected");
        return retry("パスフレーズが違います。");
    }
    let client_id = p.client_id.as_deref().unwrap_or_default();
    let challenge = p.code_challenge.as_deref().unwrap_or_default();
    match s.store.create_code(client_id, &redirect_uri, challenge) {
        Ok(code) => {
            tracing::info!(client = %client_id, "authorization approved");
            let mut pairs = vec![("code", code.as_str()), ("iss", s.issuer.as_str())];
            if let Some(st) = p.state.as_deref() {
                pairs.push(("state", st));
            }
            Redirect::to(&with_query(&redirect_uri, &pairs)).into_response()
        }
        Err(e) => internal(e),
    }
}

pub fn verify_password(phc: &str, password: &str) -> bool {
    argon2::Argon2::default()
        .verify_password(password.as_bytes(), phc)
        .is_ok()
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    use argon2::password_hash::PasswordHasher;
    argon2::Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hashing failed: {e}"))
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
}

async fn token(State(s): State<Shared>, Form(f): Form<TokenForm>) -> Response {
    if !s.token_limit.allow() {
        return oauth_error(StatusCode::TOO_MANY_REQUESTS, "slow_down", "too many requests");
    }
    let Some(client_id) = f.client_id.as_deref() else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client_id required");
    };
    let issued = match f.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri), Some(verifier)) =
                (f.code.as_deref(), f.redirect_uri.as_deref(), f.code_verifier.as_deref())
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code, redirect_uri and code_verifier are required");
            };
            if !valid_pkce_value(verifier) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "malformed code_verifier");
            }
            let grant = CodeGrant { code, client_id, redirect_uri, code_verifier: verifier };
            match s.store.exchange_code(&grant) {
                Ok(Some(t)) => t,
                Ok(None) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "invalid or expired code"),
                Err(e) => return internal(e),
            }
        }
        "refresh_token" => {
            let Some(rt) = f.refresh_token.as_deref() else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token required");
            };
            match s.store.refresh(rt, client_id) {
                Ok(Ok(t)) => t,
                Ok(Err(RefreshError::Reused)) => {
                    tracing::warn!(client = %client_id, "refresh token reuse: family revoked");
                    return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "refresh token revoked");
                }
                Ok(Err(RefreshError::Invalid)) => {
                    return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "invalid refresh token");
                }
                Err(e) => return internal(e),
            }
        }
        _ => return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "unsupported grant_type"),
    };
    let mut r = Json(json!({
        "access_token": issued.access_token,
        "token_type": "Bearer",
        "expires_in": s.store.access_ttl(),
        "refresh_token": issued.refresh_token,
        "scope": SCOPE,
    }))
    .into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn internal(e: anyhow::Error) -> Response {
    tracing::error!(error = %e, "oauth internal error");
    oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error")
}

/// Middleware for protected routes: requires a valid access token.
pub async fn require_bearer(State(s): State<Shared>, req: Request, next: Next) -> Response {
    let token = bearer(req.headers());
    let valid = match token {
        Some(t) => match s.store.verify_access(t) {
            Ok(v) => v,
            Err(e) => {
                // Not the client's fault: a 401 would make it throw its tokens away.
                tracing::error!(error = %e, "token lookup failed");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        },
        None => false,
    };
    if valid {
        return next.run(req).await;
    }
    let mut challenge = format!(r#"Bearer resource_metadata="{}""#, s.resource_metadata_url());
    if token.is_some() {
        challenge.push_str(r#", error="invalid_token""#);
    }
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}
