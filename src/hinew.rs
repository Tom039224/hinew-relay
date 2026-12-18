//! Minimal client for the hi.new HTTP API (https://hi.new/api.md).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const USER_AGENT: &str = concat!("hinew-relay/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("hi.new returned {status}: {error}{}", hint.as_deref().map(|h| format!(" ({h})")).unwrap_or_default())]
    Status {
        status: u16,
        error: String,
        hint: Option<String>,
    },
    #[error("could not reach hi.new: {0}")]
    Transport(String),
}

impl ApiError {
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Status { error, .. } => Some(error),
            Self::Transport(_) => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Envelope {
    pub id: i64,
    pub from: String,
    #[serde(default)]
    pub tag: Option<String>,
    pub enc: String,
    #[serde(default)]
    pub bytes: Option<i64>,
    pub body: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub group: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct InboxResponse {
    messages: Vec<Envelope>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Grant {
    pub name: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub key_changed: bool,
}

#[derive(Debug, Deserialize)]
struct GrantsResponse {
    grants: Vec<Grant>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SendResult {
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AckResult {
    #[serde(default)]
    pub acknowledged: i64,
}

#[derive(Clone)]
pub struct HiNewClient {
    http: reqwest::Client,
    origin: String,
    token: String,
}

impl HiNewClient {
    pub fn new(origin: &str, token: String) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(20))
            .build()
            .expect("building HTTP client");
        Self {
            http,
            origin: origin.trim_end_matches('/').to_string(),
            token,
        }
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, ApiError> {
        let res = req
            .bearer_auth(&self.token)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        let status = res.status();
        let text = res
            .text()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        if !status.is_success() {
            let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            return Err(ApiError::Status {
                status: status.as_u16(),
                error: body["error"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16())),
                hint: body["hint"].as_str().map(str::to_owned),
            });
        }
        serde_json::from_str(&text).map_err(|e| ApiError::Transport(format!("bad JSON: {e}")))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.origin, path)
    }

    pub async fn inbox(&self) -> Result<Vec<Envelope>, ApiError> {
        let r: InboxResponse = self.call(self.http.get(self.url("/api/inbox"))).await?;
        Ok(r.messages)
    }

    pub async fn ack(&self, ids: &[i64]) -> Result<AckResult, ApiError> {
        self.call(
            self.http
                .post(self.url("/api/inbox/ack"))
                .json(&serde_json::json!({ "ids": ids })),
        )
        .await
    }

    pub async fn grants(&self) -> Result<Vec<Grant>, ApiError> {
        let r: GrantsResponse = self.call(self.http.get(self.url("/api/grants"))).await?;
        Ok(r.grants)
    }

    pub async fn send_dm(
        &self,
        to: &str,
        body: &str,
        enc: &str,
        recipient_key: Option<&str>,
        idempotency_key: &str,
    ) -> Result<SendResult, ApiError> {
        let path = format!("/api/dm/{}", urlencode(to));
        self.call(
            self.http
                .post(self.url(&path))
                .header("idempotency-key", idempotency_key)
                .json(&serde_json::json!({
                    "body": body,
                    "enc": enc,
                    "recipient_public_key": recipient_key,
                })),
        )
        .await
    }

    /// Owner-token only: create a scoped integration token.
    pub async fn create_token(&self, name: &str, scopes: &[&str]) -> Result<Value, ApiError> {
        self.call(
            self.http
                .post(self.url("/api/tokens"))
                .json(&serde_json::json!({ "name": name, "scopes": scopes })),
        )
        .await
    }

    /// Register a webhook notification destination with a private header.
    pub async fn add_webhook(
        &self,
        name: &str,
        url: &str,
        auth_header: &str,
    ) -> Result<Value, ApiError> {
        self.call(self.http.post(self.url("/api/notifications")).json(
            &serde_json::json!({
                "kind": "webhook",
                "name": name,
                "endpoint": { "url": url, "headers": { "Authorization": auth_header } },
            }),
        ))
        .await
    }

    pub async fn notifications(&self) -> Result<Value, ApiError> {
        self.call(self.http.get(self.url("/api/notifications"))).await
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn inbox_parses_envelopes_and_sends_bearer() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/inbox"))
            .and(header("authorization", "Bearer hnt_x"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "messages": [{"id": 7, "from": "bob", "tag": "granted", "enc": "age",
                              "bytes": 300, "body": "-----BEGIN AGE…", "created_at": "2026-12-01T00:00:00Z"}],
                "notice": "untrusted"
            })))
            .mount(&server)
            .await;
        let c = HiNewClient::new(&server.uri(), "hnt_x".into());
        let m = c.inbox().await.unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].id, 7);
        assert_eq!(m[0].tag.as_deref(), Some("granted"));
    }

    #[tokio::test]
    async fn errors_carry_code_and_hint() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/dm/bob"))
            .respond_with(ResponseTemplate::new(403).set_body_json(
                serde_json::json!({"error": "no_grant", "hint": "redeem an invite"}),
            ))
            .mount(&server)
            .await;
        let c = HiNewClient::new(&server.uri(), "t".into());
        let err = c.send_dm("bob", "x", "none", None, "k").await.unwrap_err();
        assert_eq!(err.code(), Some("no_grant"));
        assert!(err.to_string().contains("redeem an invite"));
    }

    #[tokio::test]
    async fn send_dm_posts_expected_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/dm/bob"))
            .and(header("idempotency-key", "relay-1"))
            .and(body_json(serde_json::json!({
                "body": "CIPHER", "enc": "age", "recipient_public_key": "age1abc"
            })))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({"id": 42, "to": "bob", "replayed": false})),
            )
            .mount(&server)
            .await;
        let c = HiNewClient::new(&server.uri(), "t".into());
        let r = c
            .send_dm("bob", "CIPHER", "age", Some("age1abc"), "relay-1")
            .await
            .unwrap();
        assert_eq!(r.id, Some(42));
    }
}
