//! Non-JavaScript authentication forms retained for legacy machine clients.
//! React browser navigation and the explicit JSON API remain separate.
use axum::http::HeaderMap;
use serde_json::Value;

use crate::database::runtime::DatabaseRuntime;

/// requested
///
/// @description Only the actual executable negotiates legacy HTML. The
/// canonical in-process fixture retains its documented JSON projections.
pub(crate) fn requested(database:&DatabaseRuntime,headers:&HeaderMap)->bool {

    (matches!(database,DatabaseRuntime::DevGateway(_))
        && !headers.get("accept").and_then(|value|value.to_str().ok())
            .is_some_and(|value|value.contains("application/json")))
}

pub(crate) fn login(csrf:&str,return_to:&str,challenge:&Value,error:&str)->String {

    let error=error_notice(error);
    let fields=hidden("_csrf",csrf)+&hidden("returnTo",return_to);
    let widget=turnstile(challenge,"login");
    let body=format!(r#"<h1>Welcome back</h1><p>Sign in with your mcp_worker account.</p>{error}<form method="post" action="/login">{fields}<label for="login-username">Username</label><input id="login-username" name="username" autocomplete="username" required autofocus><label for="login-password">Password</label><input id="login-password" type="password" name="password" autocomplete="current-password" required>{widget}<button type="submit">Sign in</button></form><p><a href="/register">Request an account</a></p>"#);
    shell("mcp_worker Login",&body)
}

pub(crate) fn register(csrf:&str,open:bool,challenge:&Value,error:&str)->String {

    let notice=error_notice(error);
    let fields=if open {
        let csrf=hidden("_csrf",csrf);
        let widget=turnstile(challenge,"register");
        format!(r#"<form method="post" action="/register">{csrf}<label for="reg-username">Username</label><input id="reg-username" name="username" autocomplete="username" minlength="3" maxlength="64" required><label for="reg-email">Email</label><input id="reg-email" type="email" name="email" autocomplete="email" maxlength="254" required><label for="reg-name">Display name</label><input id="reg-name" name="display_name" maxlength="120" required><label for="reg-password">Password (10+ characters)</label><input id="reg-password" name="password" type="password" autocomplete="new-password" minlength="10" maxlength="256" required>{widget}<button type="submit">Request access</button></form>"#)
    } else {
        "<p>Registration is currently closed by the administrator.</p>".to_owned()
    };
    let body=format!(r#"<h1>Create an account</h1><p>New accounts require administrator approval before sign-in.</p>{notice}{fields}<p><a href="/login">Already approved? Sign in</a></p>"#);
    shell("Request MCP access",&body)
}

pub(crate) fn pending()->String {

    shell("Account pending",r#"<h1>Registration received</h1><p>Your account is pending administrator approval. Sign in after approval.</p><a href="/login">Back to sign in</a>"#)
}

pub(crate) fn consent(body:&Value)->String {

    let scopes=body["scopes"].as_array().map(|values|values.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default();
    let mut fields=String::new();
    for (name,value) in [
        ("client_id",body["client"]["client_id"].as_str().unwrap_or("")),
        ("redirect_uri",body["redirectUri"].as_str().unwrap_or("")),
        ("scope",scopes.as_str()),("state",body["state"].as_str().unwrap_or("")),
        ("code_challenge",body["codeChallenge"].as_str().unwrap_or("")),
        ("code_challenge_method",body["codeChallengeMethod"].as_str().unwrap_or("")),
        ("resource",body["resource"].as_str().unwrap_or("")),
        ("_csrf",body["csrfToken"].as_str().unwrap_or("")),
    ] {
        fields.push_str(&hidden(name,value));
    }
    let name=escape(body["client"]["display_name"].as_str().unwrap_or(""));
    let resource=escape(body["resource"].as_str().unwrap_or(""));
    let scopes=escape(&scopes);
    let body=format!(r#"<h1>Authorize access</h1><p><strong>{name}</strong> wants to access mcp_worker.</p><p>Resource: {resource}</p><p>Scopes: {scopes}</p><form method="post" action="/oauth/authorize">{fields}<button type="submit" name="action" value="deny">Deny</button><button type="submit" name="action" value="allow">Allow access</button></form>"#);
    shell("Authorize MCP Access",&body)
}

pub(crate) fn error(status:u16,message:&str)->String {

    let message=escape(message);
    shell("mcp_worker error",&format!("<h1>{status}</h1><p>{message}</p>"))
}

/// account_page
///
/// @description Preserve the machine-readable legacy page/form contracts
/// using the already authorized public UI projection. This is not a second
/// React application or a replacement for the browser entrypoint.
pub(crate) fn account_page(path:&str,page:&Value)->String {

    let admin=page["role"]=="admin";
    let base=if admin {"/admin"} else {"/account"};
    let csrf=hidden("_csrf",page["csrfToken"].as_str().unwrap_or(""));
    let data=&page["data"];
    let mut content=String::new();
    let nav=if admin {
        r#"<a href="/admin">Overview</a> <a href="/admin/users">Users</a> <a href="/admin/clients">OAuth Clients</a> <a href="/admin/workers">Workers</a> <a href="/admin/audit">Activity</a> <a href="/admin/onboarding">Getting Started</a> <a href="/admin/settings/database">Settings</a>"#
    } else {
        r#"<a href="/account">Home</a> <a href="/account/connect">Connect ChatGPT</a> <a href="/account/clients">My OAuth Clients</a> <a href="/account/workers">Workers</a> <a href="/account/tools">My Tools</a> <a href="/account/activity">Activity</a> <a href="/account/telegram">Telegram</a>"#
    };
    content.push_str(&format!(r#"<nav>{nav}</nav><form method="post" action="/logout">{csrf}<button type="submit">Sign out</button></form>"#));
    for name in ["success","error"] {
        if let Some(message)=page["flash"][name].as_str().filter(|text|!text.is_empty()) {
            content.push_str(&format!(r#"<p role="status">{}</p>"#,escape(message)));
        }
    }
    let title=match path {
        "/admin"=>"Overview",
        "/admin/onboarding"=>"Getting Started",
        "/admin/users"=>"Users",
        "/admin/clients"=>"OAuth Clients",
        "/account/clients"=>"My OAuth Clients",
        "/admin/workers"|"/account/workers"=>"Workers",
        "/admin/audit"=>"Audit Log",
        "/account/activity"=>"Activity",
        "/account/connect"=>"Connect ChatGPT",
        "/account/tools"=>"My Tools",
        "/account/telegram"=> "Telegram",
        "/account"=>"Home",
        _=>"Settings",
    };
    content.push_str(&format!("<h1>{title}</h1>"));
    match path {
        "/admin/clients"|"/account/clients"=>{
            if let (Some(id),Some(secret))=(page["secret"]["clientId"].as_str(),page["secret"]["clientSecret"].as_str()) {
                content.push_str(&format!(r#"<section><h2>Client secret created</h2><p>Client ID: <code>{}</code></p><p>Client secret: <code>{}</code></p></section>"#,escape(id),escape(secret)));
            }
            content.push_str(&format!(r#"<form method="post" action="{base}/clients">{csrf}<label>Display name <input name="display_name" required></label><label>Redirect URI(s) <textarea name="redirect_uris" required></textarea></label><label><input type="checkbox" name="scopes" value="mcp_worker.read" checked>Read</label><label><input type="checkbox" name="scopes" value="mcp_worker.terminal">Terminal</label><label><input type="checkbox" name="scopes" value="offline_access">Offline access</label><button type="submit">Create client</button></form>"#));
            for client in rows(&data["clients"]) {
                content.push_str(&format!("<section><h2>{}</h2><p>{}</p><p>{}</p>",field(client,"display_name"),field(client,"client_id"),field(client,"status")));
                let id=path_segment(client["id"].as_str().unwrap_or(""));
                for action in ["rotate","enable","disable","revoke","delete"] {
                    content.push_str(&format!(r#"<form method="post" action="{base}/clients/{id}/{action}">{csrf}<button type="submit">{action}</button></form>"#));
                }
                content.push_str("</section>");
            }
        }
        "/admin/workers"|"/account/workers"=>{
            content.push_str("<h2>Install &amp; Connect Worker</h2>");
            if let Some(token)=page["enrollment"]["token"].as_str() {
                content.push_str(&format!(r#"<div id="worker-enrollment-token">{}</div><p>Expires: {}</p>"#,escape(token),field(&page["enrollment"],"expires_at")));
            }
            if admin || data["personalEnrollmentEnabled"]==true {
                content.push_str(&format!(r#"<form method="post" action="{base}/workers/enrollment">{csrf}<input name="ttl_seconds" type="number" min="60" max="3600" value="600"><button type="submit">Create enrollment token</button></form>"#));
            }
            for worker in rows(&data["workers"]) {
                let id=path_segment(worker["id"].as_str().unwrap_or(""));
                content.push_str(&format!("<section><h2>{}</h2><p>{}</p><p>{}</p>",field(worker,"name"),field(worker,"id"),field(worker,"status")));
                for action in ["enable","disable","remove"] {
                    content.push_str(&format!(r#"<form method="post" action="{base}/workers/{id}/{action}">{csrf}<button type="submit">{action}</button></form>"#));
                }
                content.push_str("</section>");
            }
        }
        "/admin/users"=>{
            content.push_str(&format!(r#"<form method="post" action="/admin/users">{csrf}<input name="username" required><input name="email" type="email"><input name="display_name"><input name="password" type="password" required><button type="submit">Create user</button></form>"#));
            for user in rows(&data["users"]) {
                content.push_str(&format!("<p>{} · {} · {}</p>",field(user,"username"),field(user,"display_name"),field(user,"status")));
            }
        }
        "/admin/audit"|"/account/activity"=>{
            for log in rows(&data["logs"]) {
                content.push_str(&format!("<p>{} · {} · {} · {} · {}</p>",field(log,"request_id"),field(log,"client_display_name"),field(log,"tool_name"),field(log,"result"),field(log,"created_at")));
            }
        }
        "/account/tools"=>{
            for tool in rows(&data["tools"]) {
                content.push_str(&format!("<h2>{}</h2><p>{}</p>",field(tool,"name"),field(tool,"description")));
            }
        }
        "/admin"|"/admin/onboarding"=>{
            content.push_str(&format!("<p>First MCP call: {}</p>",if data["firstCall"]==true {"Complete"} else {"Pending"}));
            for client in rows(&data["clients"]) {content.push_str(&format!("<p>{}</p>",field(client,"display_name")));}
            for worker in rows(&data["workers"]) {content.push_str(&format!("<p>{}</p>",field(worker,"name")));}
            for profile in rows(&data["profiles"]) {content.push_str(&format!("<p>{}</p>",field(profile,"name")));}
        }
        "/account"|"/account/connect"=>{
            content.push_str(&format!(r#"<p>OAuth clients: {}</p><p><a href="/account/clients">My OAuth Clients</a></p>"#,data["clientCount"].as_u64().unwrap_or(0)));
        }
        _=>{
            if let Some(section)=data["section"].as_str() {content.push_str(&format!("<p>{}</p>",escape(section)));}
            if let Some(chat)=data["telegram"]["chatId"].as_str() {content.push_str(&format!("<p>Chat ID: {}</p>",escape(chat)));}
        }
    }
    content.push_str(&format!("<p>MCP Server URL: {}</p>",field(page,"endpoint")));
    shell(title,&content)
}

fn rows(value:&Value)->&[Value] {

    (value.as_array().map(Vec::as_slice).unwrap_or_default()) as _
}

fn field(value:&Value,name:&str)->String {

    escape(value[name].as_str().unwrap_or(""))
}

fn path_segment(value:&str)->String {

    percent_encoding::utf8_percent_encode(value,percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// legacy_page_path
///
/// @description Only actual baseline document routes are handled, never
/// the connection-status, update-check or audit-detail JSON endpoints.
pub(crate) fn legacy_page_path(path:&str)->bool {

    let matched=matches!(path,"/admin"|"/admin/onboarding"|"/admin/users"|"/admin/clients"|"/admin/workers"|"/admin/audit"
        |"/admin/settings/database"|"/admin/settings/mcp"|"/admin/settings/turnstile"|"/admin/settings/telegram"|"/admin/settings/runtime"
        |"/account"|"/account/connect"|"/account/clients"|"/account/tools"|"/account/activity"|"/account/workers"|"/account/telegram");

    matched
}

/// found_redirect
///
/// @description Only forms whose Node route uses Express's default 302.
/// Keep explicit 303 registration, user policy and Turnstile actions intact.
pub(crate) fn found_redirect(path:&str)->bool {

    if matches!(path,"/admin/settings/mcp"|"/admin/settings/telegram"|"/account/telegram"|"/account/profile"|"/account/password"
        |"/admin/clients"|"/account/clients"|"/admin/workers/enrollment"|"/account/workers/enrollment"
        |"/admin/workers/profiles"|"/account/workers/profiles") {return true;}
    let segments:Vec<&str>=path.trim_start_matches('/').split('/').collect();
    let matched=matches!(segments.as_slice(),
        ["admin"|"account","clients",_,"rotate"|"enable"|"disable"|"revoke"|"delete"]
        |["admin"|"account","workers",_,"enable"|"disable"|"rename"|"remove"]
        |["admin"|"account","workers","profiles",_,"delete"]);

    matched
}

fn shell(title:&str,body:&str)->String {

    let title=escape(title);
    let document=format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title></head><body><main>{body}</main></body></html>"#);

    document
}

fn hidden(name:&str,value:&str)->String {

    let value=escape(value);
    let field=format!(r#"<input type="hidden" name="{name}" value="{value}">"#);

    field
}

fn turnstile(challenge:&Value,action:&str)->String {

    if challenge["enabled"]!=true {return String::new();}
    let site_key=escape(challenge["siteKey"].as_str().unwrap_or(""));
    let widget=format!(r#"<div class="cf-turnstile" data-sitekey="{site_key}" data-action="{action}"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>"#);

    widget
}

fn error_notice(error:&str)->String {

    if error.is_empty() {return String::new();}
    let message=escape(error);
    let notice=format!(r#"<div role="alert">{message}</div>"#);

    notice
}

fn escape(value:&str)->String {

    value.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;").replace('\'',"&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_fields_and_display_name_are_html_escaped() {

        let body=serde_json::json!({"client":{"client_id":"fixture","display_name":"<script>alert(1)</script>"},
            "state":"\" autofocus onfocus=\"alert(1)","csrfToken":"synthetic","scopes":["mcp_worker.read"]});
        let html=consent(&body);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("name=\"state\" value=\"&quot; autofocus onfocus=&quot;alert(1)\""));
        assert!(html.contains("name=\"_csrf\" value=\"synthetic\""));
    }
}
