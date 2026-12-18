//! End-to-end over real HTTP: DCR → approval → token → MCP tools, plus webhook auth.

use crate::crypto::{Keyring, generate_identity};
use crate::hinew::HiNewClient;
use crate::oauth::{AuthState, hash_password, store::OAuthStore};
use crate::relay::Relay;
use crate::store::{Db, MessageStore};
use crate::util::{pkce_s256, random_token};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CB: &str = "https://claude.ai/api/mcp/auth_callback";
const PASSWORD: &str = "correct horse battery";
const HOOK_SECRET: &str = "hook-secret-123";

struct Env {
    base: String,
    http: reqwest::Client,
    hinew: MockServer,
    _cancel: CancellationToken,
}

async fn start() -> Env {
    let hinew = MockServer::start().await;
    let me = Keyring::parse(&generate_identity(false)).unwrap();
    let cipher = me.seal_for_self("meet at 6pm").unwrap();
    Mock::given(method("GET"))
        .and(path("/api/inbox"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"messages": [
            {"id": 5, "from": "bob", "tag": "granted", "enc": "age", "body": cipher}
        ]})))
        .mount(&hinew)
        .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let db = Db::open_in_memory().unwrap();
    let relay = Arc::new(Relay::new(
        HiNewClient::new(&hinew.uri(), "hnt_x".into()),
        MessageStore::new(db.clone()),
        me,
        false,
        crate::relay::SendPolicy::new(vec![], 5),
    ));
    let auth = Arc::new(AuthState::new(
        OAuthStore::new(db, 3600, 86400),
        base.clone(),
        format!("{base}/mcp"),
        "alice".into(),
        vec![CB.into()],
        10,
        hash_password(PASSWORD).unwrap(),
    ));
    let cancel = CancellationToken::new();
    let router = crate::app::build(
        relay.clone(),
        auth,
        HOOK_SECRET.into(),
        vec!["127.0.0.1".into(), "localhost".into()],
        cancel.clone(),
    );
    tokio::spawn(relay.run_sync_worker(cancel.clone()));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    Env { base, http, hinew, _cancel: cancel }
}

async fn obtain_tokens(env: &Env) -> (String, Value) {
    let reg: Value = env
        .http
        .post(format!("{}/register", env.base))
        .json(&json!({"client_name": "Claude", "redirect_uris": [CB], "token_endpoint_auth_method": "none"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let verifier = random_token(48);
    let form = |pw: &str| {
        vec![
            ("response_type", "code".to_string()),
            ("client_id", client_id.clone()),
            ("redirect_uri", CB.to_string()),
            ("code_challenge", pkce_s256(&verifier)),
            ("code_challenge_method", "S256".to_string()),
            ("state", "st-1".to_string()),
            ("resource", format!("{}/mcp", env.base)),
            ("password", pw.to_string()),
        ]
    };
    let bad = env.http.post(format!("{}/authorize", env.base)).form(&form("nope")).send().await.unwrap();
    assert_eq!(bad.status(), 401);

    let ok = env.http.post(format!("{}/authorize", env.base)).form(&form(PASSWORD)).send().await.unwrap();
    assert_eq!(ok.status(), 303);
    let loc = url::Url::parse(ok.headers()["location"].to_str().unwrap()).unwrap();
    assert!(loc.as_str().starts_with(CB));
    let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["iss"], env.base);

    let tok: Value = env
        .http
        .post(format!("{}/token", env.base))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", q["code"].as_str()),
            ("redirect_uri", CB),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (client_id, tok)
}

async fn rpc(env: &Env, token: &str, id: i64, method: &str, params: Value) -> reqwest::Response {
    env.http
        .post(format!("{}/mcp", env.base))
        .bearer_auth(token)
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .json(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .send()
        .await
        .unwrap()
}

/// Reads a JSON-RPC response from either a JSON or an SSE body.
async fn rpc_json(resp: reqwest::Response) -> Value {
    let text = resp.text().await.unwrap();
    if let Ok(v) = serde_json::from_str(&text) {
        return v;
    }
    text.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
        .find(|v| v.get("id").is_some())
        .unwrap_or_else(|| panic!("no JSON-RPC response in: {text}"))
}

#[tokio::test]
async fn metadata_and_unauthenticated_challenge() {
    let env = start().await;
    let prm: Value = env.http.get(format!("{}/.well-known/oauth-protected-resource", env.base))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(prm["resource"], format!("{}/mcp", env.base));
    assert_eq!(prm["authorization_servers"][0], env.base);
    let asm: Value = env.http.get(format!("{}/.well-known/oauth-authorization-server", env.base))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(asm["registration_endpoint"], format!("{}/register", env.base));

    let r = rpc(&env, "hra_bogus", 1, "tools/list", json!({})).await;
    assert_eq!(r.status(), 401);
    let www = r.headers()["www-authenticate"].to_str().unwrap();
    assert!(www.contains("resource_metadata=") && www.contains("invalid_token"), "{www}");
}

#[tokio::test]
async fn register_rejects_foreign_redirect() {
    let env = start().await;
    let r = env.http.post(format!("{}/register", env.base))
        .json(&json!({"redirect_uris": ["https://evil.example/cb"]}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn full_flow_lists_and_reads_decrypted_message() {
    let env = start().await;
    let (client_id, tok) = obtain_tokens(&env).await;
    let access = tok["access_token"].as_str().unwrap();
    assert_eq!(tok["token_type"], "Bearer");

    let init = rpc(&env, access, 1, "initialize", json!({
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"}
    })).await;
    assert_eq!(init.status(), 200);

    let tools = rpc_json(rpc(&env, access, 2, "tools/list", json!({})).await).await;
    let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap()
        .iter().map(|t| t["name"].as_str().unwrap()).collect();
    for n in ["list_messages", "read_message", "ack_messages", "send_message", "list_contacts"] {
        assert!(names.contains(&n), "missing {n} in {names:?}");
    }

    let list = rpc_json(rpc(&env, access, 3, "tools/call",
        json!({"name": "list_messages", "arguments": {}})).await).await;
    let text = list["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("\"from\": \"bob\""), "{text}");
    assert!(!text.contains("meet at 6pm"), "list must not include bodies");

    let read = rpc_json(rpc(&env, access, 4, "tools/call",
        json!({"name": "read_message", "arguments": {"id": 5}})).await).await;
    let text = read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("meet at 6pm"), "{text}");
    assert!(text.contains("untrusted"), "{text}");

    // Refresh rotation over HTTP.
    let refreshed: Value = env.http.post(format!("{}/token", env.base))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", tok["refresh_token"].as_str().unwrap()), ("client_id", client_id.as_str())])
        .send().await.unwrap().json().await.unwrap();
    assert!(refreshed["access_token"].as_str().unwrap().starts_with("hra_"));
    let reuse = env.http.post(format!("{}/token", env.base))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", tok["refresh_token"].as_str().unwrap()), ("client_id", client_id.as_str())])
        .send().await.unwrap();
    assert_eq!(reuse.status(), 400);
    assert_eq!(reuse.json::<Value>().await.unwrap()["error"], "invalid_grant");
}

#[tokio::test]
async fn webhook_requires_secret_and_triggers_sync() {
    let env = start().await;
    let url = format!("{}/hooks/hinew", env.base);
    let body = json!({"event": "inbox.new", "to": "alice", "unread": 1});
    let r = env.http.post(&url).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = env.http.post(&url).bearer_auth("wrong").json(&body).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = env.http.post(&url).bearer_auth(HOOK_SECRET).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 202);

    let mut fetched = false;
    for _ in 0..50 {
        let reqs = env.hinew.received_requests().await.unwrap();
        if reqs.iter().any(|r| r.url.path() == "/api/inbox") {
            fetched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fetched, "webhook should trigger an inbox fetch");
}
