//! The owner approval page shown during authorization.

use super::AuthorizeParams;

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn hidden(name: &str, value: Option<&str>) -> String {
    value
        .map(|v| format!(r#"<input type="hidden" name="{name}" value="{}">"#, escape(v)))
        .unwrap_or_default()
}

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;color:#222}\
h1{font-size:1.3rem}.err{color:#b00020}input[type=password]{width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}\
button{margin-top:1rem;padding:.5rem 1.2rem;font-size:1rem}.muted{color:#666;font-size:.9rem}";

pub fn approval(
    p: &AuthorizeParams,
    client_name: Option<&str>,
    handle: &str,
    error: Option<&str>,
) -> String {
    let fields = [
        hidden("response_type", p.response_type.as_deref()),
        hidden("client_id", p.client_id.as_deref()),
        hidden("redirect_uri", p.redirect_uri.as_deref()),
        hidden("code_challenge", p.code_challenge.as_deref()),
        hidden("code_challenge_method", p.code_challenge_method.as_deref()),
        hidden("state", p.state.as_deref()),
        hidden("scope", p.scope.as_deref()),
        hidden("resource", p.resource.as_deref()),
    ]
    .concat();
    let err = error
        .map(|e| format!(r#"<p class="err">{}</p>"#, escape(e)))
        .unwrap_or_default();
    let client = escape(client_name.unwrap_or("(名前なしのクライアント)"));
    let redirect = escape(p.redirect_uri.as_deref().unwrap_or(""));
    format!(
        r#"<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>hinew-relay: 接続の承認</title><style>{STYLE}</style></head><body>
<h1>hi.new 中継への接続を承認しますか？</h1>
<p><strong>{client}</strong> が hi.new/{handle} のメッセージの閲覧・既読化・送信を求めています。</p>
<p class="muted">承認後の戻り先: {redirect}</p>
{err}
<form method="post" action="/authorize">{fields}
<label for="pw">オーナーのパスフレーズ</label>
<input id="pw" type="password" name="password" autocomplete="current-password" required autofocus>
<button type="submit">承認する</button>
</form></body></html>"#,
        handle = escape(handle),
    )
}

pub fn error_page(message: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><title>hinew-relay</title>
<style>{STYLE}</style></head><body><h1>承認できません</h1><p class="err">{}</p></body></html>"#,
        escape(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_everything_user_controlled() {
        let p = AuthorizeParams {
            state: Some("\"><script>alert(1)</script>".into()),
            redirect_uri: Some("https://claude.ai/x?a=1&b=<2>".into()),
            ..Default::default()
        };
        let html = approval(&p, Some("<img src=x onerror=1>"), "me", Some("<b>bad</b>"));
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>bad"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }
}
