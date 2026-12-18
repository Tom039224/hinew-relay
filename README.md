# hinew-relay

Remote MCP server (Streamable HTTP) that lets Claude (Duet) read and send
[hi.new](https://hi.new) messages while the age private key and the hi.new token
stay on the relay. Claude only ever sees decrypted text. Design: `docs/PLAN.md`.

## Tools

| Tool | Effect |
|---|---|
| `list_messages` | sync from hi.new, list stored messages (no bodies) |
| `read_message` | decrypt one stored message (marked untrusted) |
| `ack_messages` | ack on hi.new (server copy deleted; relay keeps its copy) |
| `send_message` | encrypt to the contact's pinned key and send |
| `list_contacts` | grants, e2e status, key changes |

## Endpoints

`/mcp` (Bearer), `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`,
`/register` (DCR), `/authorize` (owner passphrase), `/token`, `/hooks/hinew` (webhook), `/healthz`.

## Setup (secrets are never printed)

```sh
B=hinew-relay; C=~/.config/hinew-relay/hinew-relay.toml   # copy from hinew-relay.example.toml
$B -c $C import-identity --from ~/.hi-new/NAME.json     # age identities -> secrets/age_identities
$B -c $C create-scoped-token --from ~/.hi-new/NAME.json # hnt_ token (messages + contacts scopes)
$B -c $C set-password                                       # owner passphrase for /authorize
$B -c $C gen-webhook-secret
$B -c $C check                                              # read-only: sync + decrypt counts
$B -c $C serve
# after the public URL works:
$B -c $C register-webhook --from ~/.hi-new/NAME.json
```

Other: `revoke-all-tokens` (log every Claude client out), `set-token` (token on stdin).

## Build for Raspberry Pi (aarch64)

```sh
cross build --release --target aarch64-unknown-linux-musl
```

systemd user unit: `deploy/hinew-relay.service`.

## License

BSD 3-Clause. Copyright (c) 2026, Kirsikka (GitHub: Tom039224). See `LICENSE`.
