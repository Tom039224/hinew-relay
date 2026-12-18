# hinew-relay: 構成案と作業計画

## 目的

Claude Duet から hi.new のメッセージを読み書きする。age 秘密鍵と hi.new の資格情報は
中継サーバー (Raspberry Pi) だけに置き、Duet には平文の本文だけを渡す。

## 調査で分かったこと (hi.new API / CLI 1.3.0 / https://hi.new/api.md)

- 受信: `GET /api/inbox` (本文込み, 最大100件), `GET /api/inbox/headers` (本文なし),
  `GET /api/inbox/:id`, `POST /api/inbox/ack {ids}` → ack で本文が消える。未 ack は 7 日で失効。
- 送信: `POST /api/dm/:name {body, enc:"age"|"none", recipient_public_key}`、
  `Idempotency-Key` ヘッダ。鍵は `GET /api/grants` で pin されたものを使い、
  `key_changed: true` なら送らない。本文は ASCII armor の age 暗号文。
- 鍵: 相手はハイブリッド (`age1pq1…`, ML-KEM-768+X25519) の場合がある。
  Rust `age` 0.13 は `age::pq` でネイティブ対応しているので外部コマンド不要。
  手元の識別子は classical X25519 (`AGE-SECRET-KEY-1…`)。`previousIdentities` も読む。
- Webhook: `POST /api/notifications {kind:"webhook", endpoint:{url, headers}}` で登録。
  中身は `{"event":"inbox.new","to":"…","unread":N}` だけ。署名は無いが
  **任意の固定ヘッダを付けられる**ので、共有シークレットで認証できる。
- スコープ付きトークン: `POST /api/tokens` で `hnt_…` を発行でき、失効も可能。

## 構成

```
Claude Duet (カスタムコネクタ)
   │ HTTPS + OAuth 2.1 (PKCE)
   ▼
Tailscale Funnel :443 ──► 127.0.0.1:8787  hinew-relay (Rust, 単一バイナリ, systemd)
   ▲                                         ├─ /mcp                  Streamable HTTP (rmcp), Bearer 必須
   │ webhook (固定シークレットヘッダ)           ├─ /.well-known/*, /register, /authorize, /token   OAuth AS
hi.new ───────────────────────────────────► ├─ /hooks/hinew          新着通知 → 取得・保存
   ▲                                         ├─ SQLite (本文は受信した暗号文のまま保存)
   └──────── HTTPS (hnt_ スコープ付きトークン) ─┘  age 識別子 (0600 ファイル)
```

### MCP ツール

| ツール | 内容 | 注釈 |
|---|---|---|
| `list_messages` | 保存済みメッセージの一覧 (本文なし: id, from, tag, 日時, 既読/ack 状態)。呼ぶたびに hi.new から同期 | read-only |
| `read_message` | 1 件を復号して平文で返す。「信頼できない外部入力」と明示して包む | read-only |
| `ack_messages` | ローカルで既読にし、hi.new 側も ack (保存済みのものだけ許可) | destructive |
| `send_message` | grant 済みの相手にだけ送信。pin された鍵で暗号化、`key_changed` なら拒否 | destructive / open-world |
| `list_contacts` (提案) | grant 一覧 (名前・e2e 可否・key_changed)。送信先を知るため。不要なら外す | read-only |

## 叩き台からの変更提案

1. **オーナートークンをラズパイに置かない。** スコープ付き `hnt_` トークン
   (`messages:list`, `messages:read`, `messages:send`, `contacts:read`, `profile:read`) を
   新規発行して中継に渡す。漏れても失効でき、ハンドル設定やトークン管理はできない。
   Webhook の登録は一度だけこの PC からオーナートークンで行う。
2. **保存は受信した暗号文のまま。** SQLite には age 暗号文を保存し、`read_message` の時だけ
   復号する。送信済みメッセージも自分の公開鍵宛に暗号化して保存する。平文が残るのは
   `enc:"none"` で届いたもの（招待レシートなど）だけ。
3. **Webhook はトリガーとしてだけ使う。** 共有シークレットヘッダを定数時間比較し、
   本文は信用せず、単に同期を 1 回走らせる（同時実行は 1 本に畳む）。ポーリングは
   起動時とツール呼び出し時だけ（hi.new 側のガイドもポーリング併用を非推奨）。
4. **OAuth は中継に内蔵した最小の認可サーバー。** 単一ユーザー前提:
   - メタデータ (RFC 9728 / RFC 8414)、動的クライアント登録 (RFC 7591)、PKCE S256 必須。
   - `redirect_uri` は許可リスト (既定: `https://claude.ai/api/mcp/auth_callback` のみ、設定で追加可)。
   - 公式ドキュメント (claude.com/docs/connectors/building/authentication.md) で確認済みの要件:
     DCR / CIMD は既定で対応 (Duet の追加画面は URL 欄のみなので DCR を使う)、PKCE S256 必須、
     未認証は 401 + `WWW-Authenticate: Bearer resource_metadata="…"`、メタデータの `resource` は
     MCP URL と完全一致、token エンドポイントは form-urlencoded、公開クライアントの
     リフレッシュトークンはローテーションし失効時は `invalid_grant`、接続元は Anthropic のクラウドで
     443 番ポート必須 (Funnel の 443 で可)。ツール結果は約 15 万文字、タイムアウト 240 秒。
   - 認可画面でオーナー用パスフレーズ (argon2id ハッシュで保存) を入力して承認。
     失敗回数でロックアウト。
   - アクセストークン 1 時間・リフレッシュトークン 30 日 (ローテーション)、DB にはハッシュのみ。
5. **プロンプトインジェクション対策。** 本文は必ず「外部からの信頼できないデータ」として
   区切って返す。送信は既存 grant 宛てだけ、`key_changed` は拒否、送信・ack には
   destructive 注釈を付けて Duet 側の承認を促す。
6. **資格情報の取り込み**は `hinew-relay import` サブコマンドで ~/.hi-new/NAME.json から
   識別子を 0600 ファイルへ書き出す（値は一切表示しない）。

## 作業順

1. Cargo プロジェクト雛形、設定 (TOML) と秘密ファイル読み込み
2. age 暗号化/復号 (x25519 + pq, armor) ― テスト先行
3. hi.new API クライアント ― モックサーバーでテスト
4. SQLite ストアと同期処理 (冪等 upsert, 単一実行)
5. MCP ツール (rmcp Streamable HTTP)
6. OAuth 認可サーバーと Bearer ミドルウェア
7. Webhook エンドポイント
8. この PC でローカル E2E (MCP Inspector 相当のクライアントで疎通、hi.new は読み取りのみ)
9. コードレビュー / セキュリティレビュー
10. aarch64 向けクロスビルド (`cross`, musl 静的リンク)、systemd ユニット
11. **要確認** スコープ付きトークン発行 → ラズパイへ転送・起動
12. **要確認** Tailscale Funnel 公開 → Webhook 登録 → Duet にコネクタ追加
