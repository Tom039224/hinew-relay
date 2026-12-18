//! Configuration (TOML) and secret files.
//!
//! Secrets live in separate files under `secrets_dir`, each readable only by the
//! owner. The server refuses to start if any of them is group- or world-readable.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const TOKEN_FILE: &str = "hinew_token";
pub const IDENTITY_FILE: &str = "age_identities";
pub const PASSWORD_FILE: &str = "owner_password.argon2";
pub const WEBHOOK_SECRET_FILE: &str = "webhook_secret";

pub const DEFAULT_REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Local bind address. Funnel forwards to it; keep it on loopback.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Public base URL, e.g. `https://host.tailnet.ts.net`. No trailing slash.
    pub public_url: String,
    pub data_dir: PathBuf,
    pub secrets_dir: PathBuf,
    pub hinew: HiNewConfig,
    #[serde(default)]
    pub oauth: OAuthConfig,
    #[serde(default)]
    pub send: SendConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiNewConfig {
    #[serde(default = "default_origin")]
    pub origin: String,
    /// Our handle, for display only.
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    #[serde(default = "default_redirects")]
    pub allowed_redirect_uris: Vec<String>,
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_secs: i64,
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_secs: i64,
    #[serde(default = "default_max_clients")]
    pub max_registered_clients: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendConfig {
    /// Allow plaintext sends to peers that have no age key. Off by default.
    #[serde(default)]
    pub allow_plaintext: bool,
    /// If non-empty, only these hi.new names may be sent to (on top of the grant check).
    #[serde(default)]
    pub allowed_recipients: Vec<String>,
    /// Upper bound on sends per hour, a backstop against injected send loops.
    #[serde(default = "default_max_sends")]
    pub max_per_hour: u32,
}

impl Default for SendConfig {
    fn default() -> Self {
        Self { allow_plaintext: false, allowed_recipients: Vec::new(), max_per_hour: default_max_sends() }
    }
}

fn default_max_sends() -> u32 {
    20
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            allowed_redirect_uris: default_redirects(),
            access_token_ttl_secs: default_access_ttl(),
            refresh_token_ttl_secs: default_refresh_ttl(),
            max_registered_clients: default_max_clients(),
        }
    }
}

fn default_listen() -> String {
    "127.0.0.1:8787".into()
}
fn default_origin() -> String {
    "https://hi.new".into()
}
fn default_redirects() -> Vec<String> {
    vec![DEFAULT_REDIRECT_URI.into()]
}
fn default_access_ttl() -> i64 {
    3600
}
fn default_refresh_ttl() -> i64 {
    30 * 24 * 3600
}
fn default_max_clients() -> i64 {
    20
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).context("parsing config")?;
        cfg.public_url = cfg.public_url.trim_end_matches('/').to_string();
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let url = url::Url::parse(&self.public_url).context("public_url is not a URL")?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
        if url.scheme() != "https" && !local {
            bail!("public_url must be https");
        }
        if self.oauth.allowed_redirect_uris.is_empty() {
            bail!("oauth.allowed_redirect_uris must not be empty");
        }
        for u in &self.oauth.allowed_redirect_uris {
            url::Url::parse(u).with_context(|| format!("redirect URI {u:?} is not a URL"))?;
        }
        if self.oauth.access_token_ttl_secs < 60 || self.oauth.refresh_token_ttl_secs < 3600 {
            bail!("token lifetimes too short (access >= 60 s, refresh >= 3600 s)");
        }
        if self.oauth.max_registered_clients < 1 || self.send.max_per_hour < 1 {
            bail!("oauth.max_registered_clients and send.max_per_hour must be positive");
        }
        Ok(())
    }

    /// URL of the MCP endpoint; the OAuth resource identifier.
    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    pub fn public_host(&self) -> String {
        url::Url::parse(&self.public_url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(p) => format!("{h}:{p}"),
                    None => h.to_string(),
                })
            })
            .unwrap_or_default()
    }

    pub fn secret_path(&self, name: &str) -> PathBuf {
        self.secrets_dir.join(name)
    }
}

/// Reads a secret file, refusing files that others can read.
pub fn read_secret(path: &Path) -> Result<String> {
    check_private(path)?;
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let text = text.trim().to_string();
    if text.is_empty() {
        bail!("{} is empty", path.display());
    }
    Ok(text)
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        bail!("{} must not be accessible by group/others (chmod 600)", path.display());
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> Result<()> {
    Ok(())
}

/// Writes a secret file with mode 0600, replacing it atomically.
pub fn write_secret(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().context("secret path has no parent")?;
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let tmp = path.with_extension("tmp");
    // Never reuse a leftover temp file: it might carry looser permissions.
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(content.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_roundtrip_and_permission_check() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s").join("x");
        write_secret(&p, "value").unwrap();
        assert_eq!(read_secret(&p).unwrap(), "value");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_secret(&p).is_err());
        }
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
public_url = "https://pi.example.ts.net/"
data_dir = "/tmp/d"
secrets_dir = "/tmp/s"
[hinew]
name = "alice"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.mcp_url(), "https://pi.example.ts.net/mcp");
        assert_eq!(c.public_host(), "pi.example.ts.net");
        assert_eq!(c.listen, "127.0.0.1:8787");
        assert_eq!(c.oauth.allowed_redirect_uris, vec![DEFAULT_REDIRECT_URI]);
        assert!(!c.send.allow_plaintext);
    }

    #[test]
    fn rejects_plain_http_public_url() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            "public_url = \"http://pi.example\"\ndata_dir=\"/d\"\nsecrets_dir=\"/s\"\n[hinew]\nname=\"a\"\n",
        )
        .unwrap();
        assert!(Config::load(&p).is_err());
    }
}
