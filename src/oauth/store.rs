//! OAuth persistence: registered clients, authorization codes, tokens.
//! Codes and tokens are stored only as SHA-256 hashes.

use crate::store::Db;
use crate::util::{now_secs, random_token, sha256_hex};
use anyhow::Result;
use rusqlite::{OptionalExtension, params};

pub const SCOPE: &str = "hinew";

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug)]
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, PartialEq)]
pub enum RefreshError {
    Invalid,
    Reused,
}

pub struct CodeGrant<'a> {
    pub code: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: &'a str,
}

pub struct OAuthStore {
    db: Db,
    access_ttl: i64,
    refresh_ttl: i64,
}

const CODE_TTL: i64 = 120;
/// Clients younger than this are never evicted, so a registration flood cannot
/// knock out a client that is mid-way through the approval flow.
const EVICT_MIN_AGE: i64 = 3600;

impl OAuthStore {
    pub fn new(db: Db, access_ttl: i64, refresh_ttl: i64) -> Self {
        Self { db, access_ttl, refresh_ttl }
    }

    pub fn access_ttl(&self) -> i64 {
        self.access_ttl
    }

    /// Registers a client. When `max_clients` is reached, the oldest client without a
    /// live refresh token is evicted; if every client is live, registration fails.
    pub fn register_client(
        &self,
        name: Option<&str>,
        redirect_uris: &[String],
        max_clients: i64,
    ) -> Result<Option<Client>> {
        let mut conn = self.db.conn();
        let tx = conn.transaction()?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;
        if count >= max_clients {
            let victim: Option<String> = tx
                .query_row(
                    "SELECT c.client_id FROM oauth_clients c
                     WHERE c.created_at <= ?2 AND NOT EXISTS (SELECT 1 FROM oauth_tokens t
                        WHERE t.client_id = c.client_id AND t.kind = 'refresh'
                          AND t.revoked = 0 AND t.expires_at > ?1)
                     ORDER BY c.created_at ASC LIMIT 1",
                    params![now_secs(), now_secs() - EVICT_MIN_AGE],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(victim) = victim else {
                return Ok(None);
            };
            tx.execute("DELETE FROM oauth_tokens WHERE client_id = ?1", params![victim])?;
            tx.execute("DELETE FROM oauth_codes WHERE client_id = ?1", params![victim])?;
            tx.execute("DELETE FROM oauth_clients WHERE client_id = ?1", params![victim])?;
        }
        let client = Client {
            client_id: format!("hrc_{}", random_token(18)),
            client_name: name.map(str::to_owned),
            redirect_uris: redirect_uris.to_vec(),
        };
        tx.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                client.client_id,
                client.client_name,
                serde_json::to_string(&client.redirect_uris)?,
                now_secs()
            ],
        )?;
        tx.commit()?;
        Ok(Some(client))
    }

    pub fn client(&self, client_id: &str) -> Result<Option<Client>> {
        let conn = self.db.conn();
        let row: Option<(Option<String>, String)> = conn
            .query_row(
                "SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((client_name, uris)) => Some(Client {
                client_id: client_id.to_owned(),
                client_name,
                redirect_uris: serde_json::from_str(&uris)?,
            }),
            None => None,
        })
    }

    pub fn create_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
    ) -> Result<String> {
        let code = random_token(32);
        let conn = self.db.conn();
        conn.execute("DELETE FROM oauth_codes WHERE expires_at < ?1", params![now_secs()])?;
        conn.execute(
            "INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, code_challenge, scope, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![sha256_hex(&code), client_id, redirect_uri, code_challenge, SCOPE, now_secs() + CODE_TTL],
        )?;
        Ok(code)
    }

    /// Redeems a code exactly once, checking client, redirect URI and PKCE.
    pub fn exchange_code(&self, grant: &CodeGrant<'_>) -> Result<Option<IssuedTokens>> {
        let mut conn = self.db.conn();
        let tx = conn.transaction()?;
        let row: Option<(String, String, String, i64, i64, Option<String>)> = tx
            .query_row(
                "SELECT client_id, redirect_uri, code_challenge, expires_at, used, family
                 FROM oauth_codes WHERE code_hash = ?1",
                params![sha256_hex(grant.code)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((client_id, redirect_uri, challenge, expires_at, used, issued_family)) = row else {
            return Ok(None);
        };
        if let Some(family) = issued_family {
            // A redeemed code came back: revoke what it produced (RFC 6749 §4.1.2).
            tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE family = ?1", params![family])?;
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "UPDATE oauth_codes SET used = 1 WHERE code_hash = ?1",
            params![sha256_hex(grant.code)],
        )?;
        let valid = used == 0
            && expires_at >= now_secs()
            && client_id == grant.client_id
            && redirect_uri == grant.redirect_uri
            && crate::util::ct_eq(&crate::util::pkce_s256(grant.code_verifier), &challenge);
        if !valid {
            tx.commit()?;
            return Ok(None);
        }
        let family = random_token(16);
        let tokens = self.issue(&tx, &client_id, &family)?;
        tx.execute(
            "UPDATE oauth_codes SET family = ?2 WHERE code_hash = ?1",
            params![sha256_hex(grant.code), family],
        )?;
        tx.commit()?;
        Ok(Some(tokens))
    }

    /// Rotates a refresh token. Presenting an already-rotated token revokes the
    /// whole token family (refresh token reuse detection).
    pub fn refresh(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<Result<IssuedTokens, RefreshError>> {
        let mut conn = self.db.conn();
        let tx = conn.transaction()?;
        let hash = sha256_hex(refresh_token);
        let row: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT client_id, family, expires_at, revoked FROM oauth_tokens
                 WHERE token_hash = ?1 AND kind = 'refresh'",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((owner, family, expires_at, revoked)) = row else {
            return Ok(Err(RefreshError::Invalid));
        };
        if owner != client_id {
            return Ok(Err(RefreshError::Invalid));
        }
        if revoked != 0 {
            tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE family = ?1", params![family])?;
            tx.commit()?;
            return Ok(Err(RefreshError::Reused));
        }
        if expires_at < now_secs() {
            return Ok(Err(RefreshError::Invalid));
        }
        tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?1", params![hash])?;
        let tokens = self.issue(&tx, &owner, &family)?;
        tx.commit()?;
        Ok(Ok(tokens))
    }

    fn issue(
        &self,
        tx: &rusqlite::Transaction<'_>,
        client_id: &str,
        family: &str,
    ) -> Result<IssuedTokens> {
        let now = now_secs();
        tx.execute("DELETE FROM oauth_tokens WHERE expires_at < ?1", params![now])?;
        let access_token = format!("hra_{}", random_token(32));
        let refresh_token = format!("hrr_{}", random_token(32));
        let mut stmt = tx.prepare(
            "INSERT INTO oauth_tokens (token_hash, kind, client_id, scope, family, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        stmt.execute(params![sha256_hex(&access_token), "access", client_id, SCOPE, family, now + self.access_ttl])?;
        stmt.execute(params![sha256_hex(&refresh_token), "refresh", client_id, SCOPE, family, now + self.refresh_ttl])?;
        Ok(IssuedTokens { access_token, refresh_token })
    }

    pub fn verify_access(&self, token: &str) -> Result<bool> {
        let conn = self.db.conn();
        let ok: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM oauth_tokens
                 WHERE token_hash = ?1 AND kind = 'access' AND revoked = 0 AND expires_at >= ?2",
                params![sha256_hex(token), now_secs()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(ok.is_some())
    }

    /// Revokes every token (CLI: `revoke-all`).
    pub fn revoke_all(&self) -> Result<usize> {
        Ok(self.db.conn().execute("UPDATE oauth_tokens SET revoked = 1 WHERE revoked = 0", [])?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::pkce_s256;

    fn store() -> OAuthStore {
        OAuthStore::new(Db::open_in_memory().unwrap(), 3600, 86400)
    }

    const CB: &str = "https://claude.ai/api/mcp/auth_callback";

    fn login(s: &OAuthStore) -> (Client, IssuedTokens) {
        let c = s.register_client(Some("Claude"), &[CB.into()], 10).unwrap().unwrap();
        let code = s.create_code(&c.client_id, CB, &pkce_s256("verifier-123")).unwrap();
        let t = s
            .exchange_code(&CodeGrant { code: &code, client_id: &c.client_id, redirect_uri: CB, code_verifier: "verifier-123" })
            .unwrap()
            .unwrap();
        (c, t)
    }

    #[test]
    fn code_flow_issues_working_tokens_and_code_is_single_use() {
        let s = store();
        let c = s.register_client(None, &[CB.into()], 10).unwrap().unwrap();
        let code = s.create_code(&c.client_id, CB, &pkce_s256("v")).unwrap();
        let g = CodeGrant { code: &code, client_id: &c.client_id, redirect_uri: CB, code_verifier: "v" };
        let t = s.exchange_code(&g).unwrap().unwrap();
        assert!(s.verify_access(&t.access_token).unwrap());
        assert!(!s.verify_access(&t.refresh_token).unwrap());
        assert!(s.exchange_code(&g).unwrap().is_none());
    }

    #[test]
    fn code_rejects_wrong_verifier_client_or_redirect() {
        let s = store();
        let c = s.register_client(None, &[CB.into()], 10).unwrap().unwrap();
        for (client, redirect, verifier) in [
            (c.client_id.as_str(), CB, "wrong"),
            ("other", CB, "v"),
            (c.client_id.as_str(), "https://evil.example/cb", "v"),
        ] {
            let code = s.create_code(&c.client_id, CB, &pkce_s256("v")).unwrap();
            let g = CodeGrant { code: &code, client_id: client, redirect_uri: redirect, code_verifier: verifier };
            assert!(s.exchange_code(&g).unwrap().is_none());
            // A failed attempt burns the code.
            let ok = CodeGrant { code: &code, client_id: &c.client_id, redirect_uri: CB, code_verifier: "v" };
            assert!(s.exchange_code(&ok).unwrap().is_none());
        }
    }

    #[test]
    fn refresh_rotates_and_detects_reuse() {
        let s = store();
        let (c, t1) = login(&s);
        let t2 = s.refresh(&t1.refresh_token, &c.client_id).unwrap().unwrap();
        assert!(s.verify_access(&t2.access_token).unwrap());
        // Reusing the rotated token revokes the family, including t2.
        assert_eq!(s.refresh(&t1.refresh_token, &c.client_id).unwrap().unwrap_err(), RefreshError::Reused);
        assert!(!s.verify_access(&t2.access_token).unwrap());
        assert_eq!(s.refresh(&t2.refresh_token, &c.client_id).unwrap().unwrap_err(), RefreshError::Reused);
    }

    #[test]
    fn refresh_rejects_other_client_and_unknown() {
        let s = store();
        let (_, t) = login(&s);
        assert_eq!(s.refresh(&t.refresh_token, "other").unwrap().unwrap_err(), RefreshError::Invalid);
        assert_eq!(s.refresh("hrr_nope", "x").unwrap().unwrap_err(), RefreshError::Invalid);
    }

    #[test]
    fn client_cap_evicts_only_old_idle_clients() {
        let s = store();
        let (live, _) = login(&s);
        let idle = s.register_client(None, &[CB.into()], 2).unwrap().unwrap();
        // Cap reached and nobody is old enough to evict: refuse.
        assert!(s.register_client(None, &[CB.into()], 2).unwrap().is_none());
        s.db.conn().execute("UPDATE oauth_clients SET created_at = created_at - 7200", []).unwrap();
        let newest = s.register_client(None, &[CB.into()], 2).unwrap().unwrap();
        assert!(s.client(&idle.client_id).unwrap().is_none());
        assert!(s.client(&live.client_id).unwrap().is_some());
        assert!(s.client(&newest.client_id).unwrap().is_some());
    }

    #[test]
    fn replayed_code_revokes_its_tokens() {
        let s = store();
        let c = s.register_client(None, &[CB.into()], 10).unwrap().unwrap();
        let code = s.create_code(&c.client_id, CB, &pkce_s256("v")).unwrap();
        let g = CodeGrant { code: &code, client_id: &c.client_id, redirect_uri: CB, code_verifier: "v" };
        let t = s.exchange_code(&g).unwrap().unwrap();
        assert!(s.exchange_code(&g).unwrap().is_none());
        assert!(!s.verify_access(&t.access_token).unwrap());
    }

    #[test]
    fn foreign_client_cannot_trigger_family_revocation() {
        let s = store();
        let (c, t1) = login(&s);
        let t2 = s.refresh(&t1.refresh_token, &c.client_id).unwrap().unwrap();
        assert_eq!(s.refresh(&t1.refresh_token, "other").unwrap().unwrap_err(), RefreshError::Invalid);
        assert!(s.verify_access(&t2.access_token).unwrap());
    }

    #[test]
    fn revoke_all_kills_access() {
        let s = store();
        let (_, t) = login(&s);
        s.revoke_all().unwrap();
        assert!(!s.verify_access(&t.access_token).unwrap());
    }
}
