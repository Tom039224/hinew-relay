mod app;
mod config;
mod crypto;
mod hinew;
mod mcp;
mod oauth;
mod relay;
mod store;
mod util;
#[cfg(test)]
mod e2e_tests;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use config::{
    Config, IDENTITY_FILE, PASSWORD_FILE, TOKEN_FILE, WEBHOOK_SECRET_FILE, read_secret,
    write_secret,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Scopes the relay needs. No profile or token management.
const RELAY_SCOPES: &[&str] = &["messages:list", "messages:read", "messages:send", "contacts:read"];

#[derive(Parser)]
#[command(version, about = "hi.new relay: remote MCP server holding the age key and hi.new token")]
struct Cli {
    /// Path to the TOML config.
    #[arg(long, short, global = true, default_value = "hinew-relay.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve,
    /// Copy the age identities from a hi.new CLI credentials file (values are never printed).
    ImportIdentity { #[arg(long)] from: PathBuf },
    /// Create a scoped hi.new token with the owner token from a CLI credentials file and store it.
    CreateScopedToken { #[arg(long)] from: PathBuf },
    /// Store a hi.new token read from stdin (e.g. an existing hnt_ token).
    SetToken,
    /// Set the owner passphrase required on the OAuth approval page.
    SetPassword,
    /// Generate the shared secret hi.new must send with webhooks.
    GenWebhookSecret,
    /// Register <public_url>/hooks/hinew as a hi.new webhook (owner token from a CLI credentials file).
    RegisterWebhook { #[arg(long)] from: PathBuf },
    /// Revoke every OAuth token issued to clients.
    RevokeAllTokens,
    /// Read-only health check against hi.new: sync, then report counts (no bodies, no ack).
    Check,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliCredentials {
    token: String,
    identity: Option<String>,
    #[serde(default)]
    previous_identities: Vec<String>,
    origin: Option<String>,
}

fn load_cli_credentials(path: &Path) -> Result<CliCredentials> {
    let text = read_secret(path)?;
    serde_json::from_str(&text).context("parsing hi.new CLI credentials (values not shown)")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hinew_relay=info,warn".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)?;
    match cli.cmd {
        Cmd::Serve => serve(cfg).await,
        Cmd::ImportIdentity { from } => import_identity(&cfg, &from),
        Cmd::CreateScopedToken { from } => create_scoped_token(&cfg, &from).await,
        Cmd::SetToken => {
            let mut token = String::new();
            std::io::stdin().read_line(&mut token)?;
            let token = token.trim();
            if !(token.starts_with("hnt_") || token.starts_with("hn_")) {
                bail!("expected a hi.new token (hnt_… or hn_…)");
            }
            write_secret(&cfg.secret_path(TOKEN_FILE), token)?;
            println!("stored token in {}", cfg.secret_path(TOKEN_FILE).display());
            Ok(())
        }
        Cmd::SetPassword => set_password(&cfg),
        Cmd::GenWebhookSecret => {
            write_secret(&cfg.secret_path(WEBHOOK_SECRET_FILE), &util::random_token(32))?;
            println!("wrote {}", cfg.secret_path(WEBHOOK_SECRET_FILE).display());
            Ok(())
        }
        Cmd::RegisterWebhook { from } => register_webhook(&cfg, &from).await,
        Cmd::Check => check(&cfg).await,
        Cmd::RevokeAllTokens => {
            let db = store::Db::open(&cfg.data_dir.join("relay.sqlite3"))?;
            let n = oauth::store::OAuthStore::new(db, 0, 0).revoke_all()?;
            println!("revoked {n} tokens");
            Ok(())
        }
    }
}

async fn serve(cfg: Config) -> Result<()> {
    let keyring = crypto::Keyring::parse(&read_secret(&cfg.secret_path(IDENTITY_FILE))?)?;
    let token = read_secret(&cfg.secret_path(TOKEN_FILE))?;
    let password_hash = read_secret(&cfg.secret_path(PASSWORD_FILE))?;
    let webhook_secret = read_secret(&cfg.secret_path(WEBHOOK_SECRET_FILE))?;
    let db = store::Db::open(&cfg.data_dir.join("relay.sqlite3"))?;

    let relay = Arc::new(relay::Relay::new(
        hinew::HiNewClient::new(&cfg.hinew.origin, token),
        store::MessageStore::new(db.clone()),
        keyring,
        cfg.send.allow_plaintext,
        relay::SendPolicy::new(cfg.send.allowed_recipients.clone(), cfg.send.max_per_hour),
    ));
    let auth = Arc::new(oauth::AuthState::new(
        oauth::store::OAuthStore::new(db, cfg.oauth.access_token_ttl_secs, cfg.oauth.refresh_token_ttl_secs),
        cfg.public_url.clone(),
        cfg.mcp_url(),
        cfg.hinew.name.clone(),
        cfg.oauth.allowed_redirect_uris.clone(),
        cfg.oauth.max_registered_clients,
        password_hash,
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let hosts = vec![cfg.public_host(), "localhost".into(), "127.0.0.1".into()];
    let router = app::build(relay.clone(), auth, webhook_secret, hosts, cancel.clone());

    tokio::spawn(relay.clone().run_sync_worker(cancel.clone()));
    relay.request_sync();

    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("binding {}", cfg.listen))?;
    tracing::info!(listen = %cfg.listen, public = %cfg.public_url, "hinew-relay started");
    let shutdown = cancel.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            wait_for_shutdown_signal().await;
            shutdown.cancel();
        })
        .await?;
    Ok(())
}

async fn check(cfg: &Config) -> Result<()> {
    let keyring = crypto::Keyring::parse(&read_secret(&cfg.secret_path(IDENTITY_FILE))?)?;
    let token = read_secret(&cfg.secret_path(TOKEN_FILE))?;
    let db = store::Db::open(&cfg.data_dir.join("relay.sqlite3"))?;
    let relay = relay::Relay::new(
        hinew::HiNewClient::new(&cfg.hinew.origin, token),
        store::MessageStore::new(db),
        keyring,
        cfg.send.allow_plaintext,
        relay::SendPolicy::new(vec![], 1),
    );
    let list = relay.list(true, 100).await?;
    println!("sync ok: {}  new: {}  unread: {}  stored(shown): {}",
        list.sync.ok, list.sync.new_messages, list.unread, list.messages.len());
    if let Some(e) = &list.sync.error {
        println!("sync error: {e}");
    }
    let (mut ok, mut failed) = (0, 0);
    for m in list.messages.iter().filter(|m| m.encrypted) {
        match relay.decrypt_only(m.id) {
            Ok(_) => ok += 1,
            Err(_) => failed += 1,
        }
    }
    println!("encrypted messages decryptable: {ok}, failed: {failed}");
    match relay.contacts().await {
        Ok(c) => println!("contacts: {} (e2e: {})", c.len(), c.iter().filter(|c| c.end_to_end_encrypted).count()),
        Err(e) => println!("contacts error: {e}"),
    }
    Ok(())
}

/// SIGINT or SIGTERM (systemd stop).
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                r = tokio::signal::ctrl_c() => if let Err(e) = r {
                    tracing::error!(error = %e, "ctrl-c handler failed; waiting for SIGTERM");
                    term.recv().await;
                },
                _ = term.recv() => {}
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "SIGTERM handler unavailable");
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
    tracing::info!("shutting down");
}

fn import_identity(cfg: &Config, from: &Path) -> Result<()> {
    let creds = load_cli_credentials(from)?;
    let lines: Vec<String> = creds
        .identity
        .into_iter()
        .chain(creds.previous_identities)
        .collect();
    let text = lines.join("\n");
    let ring = crypto::Keyring::parse(&text).context("credentials hold no usable age identity")?;
    write_secret(&cfg.secret_path(IDENTITY_FILE), &text)?;
    let kind = if ring.own_recipient().starts_with("age1pq1") { "hybrid PQ" } else { "X25519" };
    println!(
        "stored {} identit{} (current: {kind}) in {}",
        lines.len(),
        if lines.len() == 1 { "y" } else { "ies" },
        cfg.secret_path(IDENTITY_FILE).display()
    );
    Ok(())
}

async fn create_scoped_token(cfg: &Config, from: &Path) -> Result<()> {
    let creds = load_cli_credentials(from)?;
    let origin = creds.origin.as_deref().unwrap_or(&cfg.hinew.origin);
    let client = hinew::HiNewClient::new(origin, creds.token);
    let res = client.create_token("hinew-relay", RELAY_SCOPES).await?;
    let token = ["token", "secret", "access_token"]
        .iter()
        .find_map(|k| res[*k].as_str())
        .filter(|t| t.starts_with("hnt_"))
        .context("hi.new response had no hnt_ token")?;
    write_secret(&cfg.secret_path(TOKEN_FILE), token)?;
    let id = res["id"].to_string();
    println!(
        "created scoped token (id {id}, scopes {}) and stored it in {}",
        RELAY_SCOPES.join(","),
        cfg.secret_path(TOKEN_FILE).display()
    );
    Ok(())
}

fn set_password(cfg: &Config) -> Result<()> {
    let pw = rpassword::prompt_password("Owner passphrase (min 12 chars): ")?;
    if pw.chars().count() < 12 {
        bail!("passphrase too short");
    }
    if rpassword::prompt_password("Repeat: ")? != pw {
        bail!("passphrases differ");
    }
    write_secret(&cfg.secret_path(PASSWORD_FILE), &oauth::hash_password(&pw)?)?;
    println!("stored passphrase hash in {}", cfg.secret_path(PASSWORD_FILE).display());
    Ok(())
}

async fn register_webhook(cfg: &Config, from: &Path) -> Result<()> {
    let creds = load_cli_credentials(from)?;
    let secret = read_secret(&cfg.secret_path(WEBHOOK_SECRET_FILE))?;
    let origin = creds.origin.as_deref().unwrap_or(&cfg.hinew.origin);
    let client = hinew::HiNewClient::new(origin, creds.token);
    let url = format!("{}/hooks/hinew", cfg.public_url);
    client
        .add_webhook("hinew-relay", &url, &format!("Bearer {secret}"))
        .await?;
    let list = client.notifications().await?;
    let n = list["destinations"].as_array().map_or(0, Vec::len);
    println!("registered webhook {url}; hi.new now lists {n} destination(s)");
    Ok(())
}
