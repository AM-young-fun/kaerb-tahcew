//! `wxapi` — a WeChat account as a local HTTP API.
//!
//! Start it, scan the QR printed in the console once, and then talk to the
//! account over REST. Nothing about this process is Windows-specific or
//! UI-specific: it is the same wire protocol the official client speaks.
//!
//! ```text
//! wxapi --state-dir ./state --port 8765
//!   GET  /api/status
//!   GET  /api/qr
//!   GET  /api/contacts            ?refresh=1
//!   GET  /api/chats
//!   POST /api/sync
//!   POST /api/send/text           {"to": "...", "text": "..."}
//!   POST /api/send/image          {"to": "...", "path": "..."}
//!   POST /api/send/video          {"to": "...", "path": "...", "seconds": 3}
//!   POST /api/send/voice          {"to": "...", "path": "...", "duration_ms": 3000}
//! ```
//!
//! `to` accepts either a raw WeChat username (`wxid_...`, `...@chatroom`) or a
//! contact display name / remark, which is resolved against the address book.

use anyhow::{Context, Result};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as _;

use wxproto::client::{Client, LoginStatus};
use wxproto::media::{self, StoredChat, StoredContact, StoredMessage};
use wxproto::{qr, AccountStore};

pub mod db;

/// Apply `WXAPI_PROXY` / `ALL_PROXY` to every outbound connection this process
/// makes (the WeChat hosts, the CDN, and the HTTP clients). A SOCKS5 proxy is
/// the usual way to give a datacenter deployment a residential egress.
/// `WXAPI_CLIENT_VERSION` overrides the version word the client advertises.
pub fn init_client_version_from_env() -> anyhow::Result<()> {
    if let Ok(raw) = std::env::var("WXAPI_CLIENT_VERSION") {
        let raw = raw.trim();
        if !raw.is_empty() {
            let version: i32 = raw
                .parse()
                .with_context(|| format!("WXAPI_CLIENT_VERSION={raw:?} is not an i32"))?;
            wxproto::client::set_default_client_version(version)?;
            println!("client version word: {version}");
        }
    }
    Ok(())
}

pub fn init_proxy_from_env() -> anyhow::Result<()> {
    let url = std::env::var("WXAPI_PROXY")
        .ok()
        .or_else(|| std::env::var("ALL_PROXY").ok())
        .or_else(|| std::env::var("all_proxy").ok());
    wxproto::proxy::configure(url.as_deref())?;
    if let Some(proxy) = wxproto::proxy::configured() {
        println!(
            "egress via SOCKS5 {}:{} (auth: {})",
            proxy.host,
            proxy.port,
            if proxy.user.is_some() { "yes" } else { "no" }
        );
    }
    Ok(())
}

/// The proxy URL for the HTTP clients, if one is configured.
pub fn proxy_url() -> Option<String> {
    std::env::var("WXAPI_PROXY")
        .ok()
        .filter(|value| !value.trim().is_empty())
}
pub mod fetch;
pub mod tenant;

/// Everything a handler needs. Public so a test can drive a handler directly,
/// which avoids pulling a whole HTTP client into the dev-dependencies.
#[derive(Clone)]
pub struct App {
    pub client: Client,
    pub store: AccountStore,
    pub state: Arc<Mutex<LocalState>>,
    pub qr_png: Arc<Mutex<Option<Vec<u8>>>>,
    /// Current challenge link, so a headless caller can still act on it.
    pub login_link: Arc<Mutex<Option<String>>>,
    /// Set by a clean logout so the sync loop stops instead of retrying a dead
    /// session every 20 seconds forever.
    pub shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// What the phone has done so far: "pending", "scanned", "approved". Lets a
    /// caller tell "not scanned yet" from "waiting for you to confirm".
    pub login_phase: Arc<Mutex<Option<&'static str>>>,
    /// Unix seconds of the last successful sync, and how many have failed in a
    /// row. A long-running process needs a way to say "the session is alive".
    pub last_sync: Arc<std::sync::atomic::AtomicU64>,
    pub sync_failures: Arc<std::sync::atomic::AtomicU32>,
    /// Every message the sync loop stores is published here; `GET /api/events`
    /// is a subscriber.
    pub events: tokio::sync::broadcast::Sender<Value>,
}

impl App {
    pub fn new(client: Client, store: AccountStore, state: Arc<Mutex<LocalState>>) -> Self {
        Self {
            client,
            store,
            state,
            qr_png: Arc::new(Mutex::new(None)),
            login_link: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            login_phase: Arc::new(Mutex::new(None)),
            last_sync: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            sync_failures: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            events: tokio::sync::broadcast::channel(512).0,
        }
    }
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct LocalState {
    pub cursor: Vec<u8>,
    pub own_username: String,
    pub contacts: Vec<StoredContact>,
    pub chats: Vec<StoredChat>,
    pub messages: Vec<StoredMessage>,
}

impl LocalState {
    fn load(store: &AccountStore, own: &str) -> Self {
        let saved = store.load_or_default(own);
        // The cursor alone is written every sync; the rest of the state is
        // written when it changes, so the standalone copy is the fresh one.
        let cursor = match store.load_cursor() {
            Some(cursor) if !cursor.is_empty() => cursor,
            _ => saved.cursor,
        };
        Self {
            cursor,
            own_username: own.to_string(),
            contacts: saved.contacts,
            chats: saved.chats,
            messages: saved.messages,
        }
    }

    /// Write just the cursor: cheap enough for every sync.
    fn persist_cursor(&self, store: &AccountStore) {
        if let Err(e) = store.save_cursor(&self.cursor) {
            eprintln!("cannot save the cursor: {e:#}");
        }
    }

    fn persist(&self, store: &AccountStore) {
        let saved = wxproto::store::LocalState {
            cursor: self.cursor.clone(),
            own_username: self.own_username.clone(),
            contacts: self.contacts.clone(),
            chats: self.chats.clone(),
            messages: self.messages.clone(),
        };
        if let Err(e) = store.save_state(&saved) {
            eprintln!("warn: cannot persist local state: {e}");
        }
    }

    /// Fold newly synced messages into the session list.
    fn ingest(&mut self, messages: &[wxproto::wire::AddMessage]) -> Vec<StoredMessage> {
        let mut fresh: Vec<StoredMessage> = Vec::new();
        for message in messages {
            // A Type 51 control is not a message: it says the *other* side read
            // this conversation, and is the only thing that clears unread.
            if message.message_type == 51 {
                if let Some(control) = wxproto::wire::parse_read_control(&message.content) {
                    let thread = if control.peer.is_empty() {
                        message.to.clone()
                    } else {
                        control.peer.clone()
                    };
                    if control.op == 2 || control.op == 5 {
                        if let Some(chat) = self.chats.iter_mut().find(|c| c.peer == thread) {
                            chat.unread = 0;
                        }
                    }
                    continue;
                }
            }
            let Some(stored) = stored_message(message, &self.own_username) else {
                continue;
            };
            let peer = stored.peer.clone();
            let outgoing = stored.outgoing;
            let is_group = wxproto::wire::is_group_id(&peer);
            let text = stored.text.clone();
            let display = self.display_for(&peer);
            let index = match self.chats.iter().position(|c| c.peer == peer) {
                Some(index) => index,
                None => {
                    self.chats.push(StoredChat {
                        peer: peer.clone(),
                        display: display.clone(),
                        unread: 0,
                        last_text: String::new(),
                        last_at: 0,
                        is_group,
                    });
                    self.chats.len() - 1
                }
            };
            {
                let entry = &mut self.chats[index];
                if !outgoing {
                    entry.unread = entry.unread.saturating_add(1);
                }
                if message.created_at >= entry.last_at {
                    entry.last_at = message.created_at;
                    entry.last_text = text.clone();
                }
                entry.display = display;
            }
            fresh.push(stored.clone());
            self.messages.push(stored);
        }
        if self.messages.len() > 5000 {
            let drop_count = self.messages.len() - 5000;
            self.messages.drain(..drop_count);
        }
        self.chats.sort_by_key(|c| std::cmp::Reverse(c.last_at));
        fresh
    }

    fn display_for(&self, peer: &str) -> String {
        self.contacts
            .iter()
            .find(|c| c.username == peer)
            .map(|c| c.display().to_string())
            .unwrap_or_else(|| peer.to_string())
    }

    /// Every contact matching `target`, best match first.
    ///
    /// A display name rarely matches byte-for-byte: the remark may live on one
    /// side and the nickname on the other, the case may differ, or the name may
    /// carry padding. So: exact username, then exact remark/nickname ignoring
    /// case and surrounding space, then a substring match anywhere.
    fn resolve_matches(&self, target: &str) -> Vec<&StoredContact> {
        let wanted = target.trim();
        if wanted.is_empty() {
            return Vec::new();
        }
        let lower = wanted.to_lowercase();
        let equals = |value: Option<&str>| {
            value
                .map(|v| v.trim().to_lowercase() == lower)
                .unwrap_or(false)
        };
        let holds = |value: &str| value.to_lowercase().contains(&lower);

        let mut ranked: Vec<&StoredContact> = Vec::new();
        for contact in &self.contacts {
            if contact.username == wanted {
                push_unique(&mut ranked, contact);
            }
        }
        for contact in &self.contacts {
            if equals(contact.remark.as_deref()) || equals(contact.nickname.as_deref()) {
                push_unique(&mut ranked, contact);
            }
        }
        for contact in &self.contacts {
            if contact.remark.as_deref().map(holds).unwrap_or(false)
                || contact.nickname.as_deref().map(holds).unwrap_or(false)
                || holds(contact.display())
                || holds(&contact.username)
            {
                push_unique(&mut ranked, contact);
            }
        }
        ranked
    }

    /// Best single match, or `None`.
    fn resolve(&self, target: &str) -> Option<String> {
        self.resolve_matches(target)
            .first()
            .map(|contact| contact.username.clone())
    }
}

/// The stored form of one wire message, or `None` when it is a read control
/// rather than a message. Shared by the single-account `LocalState` and the
/// multi-tenant store so both describe a message the same way.
pub fn stored_message(
    message: &wxproto::wire::AddMessage,
    own_username: &str,
) -> Option<StoredMessage> {
    if message.message_type == 51 && wxproto::wire::parse_read_control(&message.content).is_some()
    {
        return None;
    }
    // The sync decoder already derives this from the sender, but own identity
    // is known here too - and the sender is the authority.
    let outgoing = if own_username.is_empty() {
        message.outgoing
    } else {
        message.from == own_username
    };
    Some(StoredMessage {
        peer: message.peer.clone(),
        from: message.from.clone(),
        outgoing,
        message_type: message.message_type,
        text: describe(message),
        at: message.created_at,
        raw: match message.message_type {
            // 49 as well: a quote-reply is appmsg XML and its refermsg is the
            // only place that says what kind of message was quoted.
            3 | 43 | 47 | 49 => Some(message.content.clone()),
            _ => None,
        },
    })
}

/// The text of a `<tag>` element in a WeChat XML blob, unescaped.
fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(unescape_xml(&xml[start..end]))
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// A quote-reply arrives as appmsg XML: the quoted message inside `<refermsg>`
/// and the new text as `<title>`. Models cannot see any of that unless it is
/// spelled out, so the reference becomes a readable prefix on the text.
fn appmsg_text(message: &wxproto::wire::AddMessage) -> String {
    let Some(xml) = message.content_text.as_deref() else {
        return "[链接/文件]".into();
    };
    let body = tag_text(xml, "title").unwrap_or_default();
    if let Some(start) = xml.find("<refermsg>") {
        let inner = &xml[start..];
        let end = inner.find("</refermsg>").unwrap_or(inner.len());
        let quoted = &inner[..end];
        let who = tag_text(quoted, "displayname").unwrap_or_default();
        let content = tag_text(quoted, "content").unwrap_or_default();
        let label = quoted_label(&content);
        let quoted = label.as_str();
        if body.is_empty() {
            return format!("[引用 {}: {}]", who, quoted);
        }
        return format!("[引用 {}: {}]\n{}", who, quoted, body);
    }
    let des = tag_text(xml, "des").or_else(|| tag_text(xml, "url")).unwrap_or_default();
    match (body.is_empty(), des.is_empty()) {
        (false, false) => format!("{body} — {des}"),
        (false, true) => body,
        (true, false) => des,
        (true, true) => "[链接/文件]".into(),
    }
}

/// What a quoted message was, in words a model can use: the raw descriptor of a
/// quoted picture is not something to paste into a prompt.
fn quoted_label(content: &str) -> String {
    if content.is_empty() {
        return "[非文字内容]".into();
    }
    if content.contains("<img") {
        return "[图片]".into();
    }
    if content.contains("<videomsg") {
        return "[视频]".into();
    }
    if content.contains("<voicemsg") {
        return "[语音]".into();
    }
    if content.contains("<emoji") {
        return "[表情]".into();
    }
    content.chars().take(200).collect()
}

/// The quoted message's content (the unescaped descriptor for a picture), read
/// from an appmsg's raw bytes.
pub fn quoted_content(raw: &[u8]) -> Option<String> {
    let xml = String::from_utf8_lossy(raw);
    let start = xml.find("<refermsg>")?;
    let inner = &xml[start..];
    let end = inner.find("</refermsg>").unwrap_or(inner.len());
    tag_text(&inner[..end], "content")
}

/// Who and what a quote-reply refers to, for the channel's structured `quote`.
pub fn quoted_info(raw: &[u8]) -> Option<(String, String)> {
    let xml = String::from_utf8_lossy(raw);
    let start = xml.find("<refermsg>")?;
    let inner = &xml[start..];
    let end = inner.find("</refermsg>").unwrap_or(inner.len());
    let quoted = &inner[..end];
    let who = tag_text(quoted, "displayname").unwrap_or_default();
    let content = tag_text(quoted, "content").unwrap_or_default();
    Some((who, quoted_label(&content)))
}

/// The platform's own accounts (WeChat Team, file transfer, official notices).
/// A bot answering them is pure noise - they never reply - and one of them spent
/// an afternoon in a loop with Mochi.
pub fn is_official_account(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "weixin"
            | "wechat"
            | "filehelper"
            | "fmessage"
            | "medianote"
            | "newsapp"
            | "floatbottle"
            | "tmessage"
            | "qqmail"
            | "qqsync"
            | "weixinremotelogin"
            | "officialaccounts"
            | "notifymessage"
            | "notification_messages"
    ) || lower.starts_with("brandservicesessionholder")
        || lower.starts_with("brandsessionholder")
        || lower.starts_with("opencustomerservicemsg")
}

fn describe(message: &wxproto::wire::AddMessage) -> String {
    match message.message_type {
        1 => message.content_text.clone().unwrap_or_default(),
        3 => "[图片]".into(),
        34 => "[语音]".into(),
        43 => "[视频]".into(),
        47 => "[表情]".into(),
        49 => appmsg_text(message),
        51 => "[已读回执]".into(),
        10000 => "[系统消息]".into(),
        other => format!("[type {other}]"),
    }
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

/// Get an account the cheapest way that works:
///
/// 1. a saved `AccountState`;
/// 2. a persisted *approved* attempt, whose credential exchange can be retried
///    after a restart without another phone scan;
/// 3. a fresh QR challenge.
async fn ensure_login(
    client: &Client,
    store: &AccountStore,
    app_qr: &Arc<Mutex<Option<Vec<u8>>>>,
    link_holder: &Arc<Mutex<Option<String>>>,
    phase: &Arc<Mutex<Option<&'static str>>>,
) -> Result<()> {
    if client.account().is_some() {
        return Ok(());
    }

    // A saved account is worth one cheap probe before anything interactive: the
    // session may simply still be alive, and if it is not, `secautoauth` can
    // usually renew it with no phone at all.
    if store.has_account() {
        match store.load_account() {
            Ok(account) => {
                println!(
                    "发现已保存的登录态 {} / found a saved account, probing it",
                    account.own_username
                );
                match client.adopt(account) {
                    Ok(()) => match client.sync(&[]).await {
                        Ok(batch) => {
                            println!(
                                "保存的会话仍然有效（本页 {} 条消息）/ saved session is alive",
                                batch.commands.len()
                            );
                            return Ok(());
                        }
                        Err(e) => {
                            eprintln!(
                                "保存的会话已失效（{e:#}），尝试自动续期 / stale, trying secautoauth"
                            );
                            match client.renew(device_name()).await {
                                Ok(account) => {
                                    if let Err(e) = store.save_account(&account) {
                                        eprintln!("cannot save the renewed account: {e:#}");
                                    }
                                    println!(
                                        "自动续期成功，无需扫码 / renewed without a scan: uin={}",
                                        account.uin
                                    );
                                    return Ok(());
                                }
                                Err(e) => {
                                    eprintln!(
                                        "自动续期失败（{e:#}），改为向手机推送登录确认 / renewal failed, pushing instead"
                                    );
                                    // A push login needs no QR image: the phone gets a
                                    // confirmation prompt. Only reachable once an
                                    // account has been saved at least once.
                                    match client.start_push_login(device_name()).await {
                                        Ok(mut attempt) => {
                                            println!(
                                                "已向手机推送登录确认，无需扫码 / pushed a confirmation to the phone"
                                            );
                                            let deadline = std::time::Instant::now()
                                                + Duration::from_secs(180);
                                            let mut approved = false;
                                            while std::time::Instant::now() < deadline {
                                                match client.poll_login(&mut attempt).await {
                                                    Ok(LoginStatus::Approved) => {
                                                        approved = true;
                                                        break;
                                                    }
                                                    Ok(LoginStatus::Scanned) => {
                                                        println!("手机已确认 / confirmed on the phone");
                                                        std::thread::sleep(
                                                            Duration::from_millis(1200),
                                                        );
                                                    }
                                                    Ok(LoginStatus::Rejected
                                                    | LoginStatus::Expired) => break,
                                                    Ok(LoginStatus::Pending) => std::thread::sleep(
                                                        Duration::from_millis(2000),
                                                    ),
                                                    Err(err) => {
                                                        eprintln!("push poll: {err:#}");
                                                        std::thread::sleep(
                                                            Duration::from_millis(2000),
                                                        );
                                                    }
                                                }
                                            }
                                            if approved {
                                                match client.complete_login(&mut attempt).await {
                                                    Ok(account) => {
                                                        let _ = store.save_account(&account);
                                                        println!(
                                                            "推送登录成功 / push login succeeded: uin={} 账号={}",
                                                            account.uin, account.own_username
                                                        );
                                                        return Ok(());
                                                    }
                                                    Err(err) => eprintln!(
                                                        "推送登录换凭证失败 / push exchange failed: {err:#}"
                                                    ),
                                                }
                                            } else {
                                                eprintln!(
                                                    "推送确认超时，回退到扫码 / push login timed out, falling back"
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            eprintln!("pushloginurl 失败 / failed: {err:#}")
                                        }
                                    }
                                }
                            }
                        }
                    },
                    Err(e) => eprintln!("saved account rejected: {e:#}"),
                }
            }
            Err(e) => eprintln!("cannot read the saved account: {e:#}"),
        }
    }

    if let Some(pending) = store.load_pending() {
        println!("发现上次已确认但未换凭证的登录 / retrying a previously approved login");
        if let Err(e) = client.set_hosts(&pending.long_host, &pending.short_host) {
            eprintln!("pending hosts: {e:#}");
        }
        if let Ok(mut attempt) = pending.attempt() {
            match client.complete_login(&mut attempt).await {
                Ok(account) => {
                    store.clear_pending();
                    println!("登录成功: uin={} 账号={}", account.uin, account.own_username);
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("上次的登录已失效，重新扫码 / pending login failed: {e:#}");
                    store.clear_pending();
                }
            }
        }
    }
    run_qr_login(client, store, app_qr, link_holder, phase).await
}

/// Print the QR, then poll until the phone approves. Reprints whenever the
/// challenge expires, because a QR challenge only lives a few minutes.
async fn run_qr_login(
    client: &Client,
    store: &AccountStore,
    app_qr: &Arc<Mutex<Option<Vec<u8>>>>,
    link_holder: &Arc<Mutex<Option<String>>>,
    phase: &Arc<Mutex<Option<&'static str>>>,
) -> Result<()> {
    let computer_name = device_name().to_string();
    // A challenge younger than this is still worth resuming: a restart must not
    // invalidate the QR the user already has on screen.
    // Matches the refresh backstop: a restart must not throw away a challenge
    // that is still perfectly scannable.
    const RESUME_LIMIT: u64 = 870;
    let now = wire_time();
    let resumed = store
        .load_qr()
        .filter(|qr| qr.age_seconds(now) < RESUME_LIMIT)
        .and_then(|qr| qr.attempt().ok());
    let challenge_age;
    let mut attempt = match resumed {
        Some(attempt) => {
            challenge_age = store.load_qr().map(|q| q.age_seconds(now)).unwrap_or(0);
            println!(
                "恢复上一次的二维码（{} 秒前）/ resuming the previous challenge",
                store.load_qr().map(|q| q.age_seconds(now)).unwrap_or(0)
            );
            attempt
        }
        None => {
            challenge_age = 0;
            let attempt = client
                .start_qr_login(&computer_name)
                .await
                .context("request a login QR from the WeChat login service")?;
            if let Err(e) = store.save_qr(&wxproto::PendingQr::capture(&attempt, wire_time())) {
                eprintln!("cannot persist the challenge: {e:#}");
            }
            attempt
        }
    };
    show_qr(&attempt, app_qr, link_holder, challenge_age);

    // Not a 15-minute attempt: the user may be asleep for hours, and nothing
    // here is expensive, so keep a scannable QR alive until it is used.
    let deadline = std::time::Instant::now() + Duration::from_secs(24 * 3600);
    // Wall-clock, not a poll counter: a challenge silently stops being usable
    // after a couple of minutes, and a run of transport errors must not stop us
    // replacing it.
    // Deliberately long: a challenge that still answers `Pending` is usable.
    // The server-declared expiry is the real trigger, and a replaced challenge
    // keeps being polled, so this is only a backstop against a challenge that
    // dies without saying so. The PNG and the link file therefore stay put.
    let refresh_every = Duration::from_secs(900);
    let mut refreshed_at = std::time::Instant::now();
    println!("提示：码约 3 分钟有效，失效会自动换新；扫码前重读一次 login-qr.png 最稳。");
    // A challenge lives only about three minutes and a replaced one stays
    // scannable for a while after that. Keep the recent ring pollable, at a
    // slower cadence, so scanning an image the user opened minutes ago still
    // works instead of silently failing.
    const RING: usize = 6;
    const RING_POLL_EVERY: Duration = Duration::from_secs(3);
    const CURRENT_POLL_EVERY: Duration = Duration::from_millis(3000);
    let mut ring: Vec<wxproto::LoginAttempt> = Vec::new();
    // Only used to make the log narrate a scan; nothing depends on it.
    let mut last_status: Option<LoginStatus> = None;
    let mut ring_cursor = 0usize;
    let mut ring_polled_at = std::time::Instant::now();
    let mut attempt = loop {
        if std::time::Instant::now() > deadline {
            anyhow::bail!("login timed out");
        }
        if refreshed_at.elapsed() > refresh_every
            && !matches!(attempt.status(), LoginStatus::Scanned)
        {
            match client.start_qr_login(&computer_name).await {
                Ok(next) => {
                    println!("登录码到期，已换新 / challenge replaced");
                    last_status = None;
                    if let Err(e) = store.save_qr(&wxproto::PendingQr::capture(&next, wire_time()))
                    {
                        eprintln!("cannot persist the challenge: {e:#}");
                    }
                    ring.push(std::mem::replace(&mut attempt, next));
                    if ring.len() > RING {
                        ring.remove(0);
                    }
                    show_qr(&attempt, app_qr, link_holder, 0);
                }
                Err(e) => eprintln!("re-request QR: {e:#}"),
            }
            refreshed_at = std::time::Instant::now();
        }
        match client.poll_login(&mut attempt).await {
            Ok(LoginStatus::Approved) => {
                *phase.lock().unwrap() = Some("approved");
                println!("手机已确认授权 / approved on the phone");
                break attempt;
            }
            Ok(LoginStatus::Scanned) => {
                *phase.lock().unwrap() = Some("scanned");
                if last_status != Some(LoginStatus::Scanned) {
                    println!("已扫码，请在手机上点确认 / scanned, confirm on the phone");
                    last_status = Some(LoginStatus::Scanned);
                }
                std::thread::sleep(Duration::from_millis(1200));
            }
            Ok(LoginStatus::Pending) => {
                *phase.lock().unwrap() = Some("pending");
                if last_status == Some(LoginStatus::Scanned) {
                    println!("回到未扫码状态（换码了）/ back to pending");
                    last_status = Some(LoginStatus::Pending);
                }
                std::thread::sleep(CURRENT_POLL_EVERY);
            }
            Ok(LoginStatus::Rejected | LoginStatus::Expired) => {
                println!("二维码失效，重新获取 / QR expired, requesting a new one");
                last_status = None;
                attempt = client.start_qr_login(&computer_name).await?;
                if let Err(e) = store.save_qr(&wxproto::PendingQr::capture(&attempt, wire_time())) {
                    eprintln!("cannot persist the challenge: {e:#}");
                }
                show_qr(&attempt, app_qr, link_holder, 0);
                refreshed_at = std::time::Instant::now();
            }
            Err(e) => {
                let text = e.to_string();
                if text.contains("-2007") || text.contains("-2008") {
                    println!("登录码已失效（{text}），重新获取 / challenge expired, retrying");
                    match client.start_qr_login(&computer_name).await {
                        Ok(next) => {
                            attempt = next;
                            if let Err(e) =
                                store.save_qr(&wxproto::PendingQr::capture(&attempt, wire_time()))
                            {
                                eprintln!("cannot persist the challenge: {e:#}");
                            }
                            show_qr(&attempt, app_qr, link_holder, 0);
                            refreshed_at = std::time::Instant::now();
                        }
                        Err(e) => eprintln!("re-request QR: {e:#}"),
                    }
                } else {
                    eprintln!("poll: {e:#}");
                }
                std::thread::sleep(Duration::from_millis(2500));
            }
        }
        // A scan may have landed on any recently replaced challenge. Poll one
        // entry per tick, round robin, so every entry is revisited regularly
        // without extra request pressure.
        if !ring.is_empty() && ring_polled_at.elapsed() >= RING_POLL_EVERY {
            ring_polled_at = std::time::Instant::now();
            let index = ring_cursor % ring.len();
            match client.poll_login(&mut ring[index]).await {
                Ok(LoginStatus::Approved) => {
                    println!(
                        "较早的一张二维码被扫码并确认（环内第 {} / 共 {}）/ older challenge approved",
                        index + 1,
                        ring.len()
                    );
                    break ring.remove(index);
                }
                Ok(LoginStatus::Rejected | LoginStatus::Expired) => {
                    ring.remove(index);
                }
                Ok(_) => {}
                Err(e) => {
                    let text = e.to_string();
                    if text.contains("-2007") || text.contains("-2008") {
                        ring.remove(index);
                    }
                }
            }
            ring_cursor = ring_cursor.wrapping_add(1);
        }
    };

    // Record the approval *before* the exchange: a crash, or a first attempt
    // rejected by a 301, then costs a retry rather than a new scan.
    if let Some(pending) = wxproto::PendingAuth::capture(&attempt, client.hosts()) {
        if let Err(e) = store.save_pending(&pending) {
            eprintln!("cannot persist the pending login: {e:#}");
        }
    }
    println!("已扫码，正在换取登录凭证 / approved, exchanging credentials");
    let account = client.complete_login(&mut attempt).await?;
    store.clear_pending();
    store.clear_qr();
    println!("登录成功: uin={} 账号={}", account.uin, account.own_username);
    Ok(())
}

/// The installation device, loaded from the state dir or created once.
///
/// A requested device type is applied to it rather than bypassed: the pinned
/// profile would otherwise make `--device-type` a silent no-op after the first
/// run, since the profile comes from disk and never goes through
/// `DeviceProfile::generate`.
pub fn pinned_device(
    store: &AccountStore,
    requested_type: Option<&str>,
) -> Result<wxproto::client::DeviceProfile> {
    let mut device = match store.load_device() {
        Some(device) => device,
        None => {
            let device = wxproto::client::DeviceProfile::generate()?;
            let _ = store.save_device(&device);
            device
        }
    };
    if let Some(kind) = requested_type {
        let kind = kind.trim();
        if !kind.is_empty() && device.device_type != kind {
            println!("固定设备类型改为 {kind} 并落盘 / pinned device type updated");
            device.device_type = kind.to_string();
            let _ = store.save_device(&device);
        }
    }
    Ok(device)
}

/// Render one challenge to the console and remember its PNG for `GET /api/qr`.
fn show_qr(
    attempt: &wxproto::client::LoginAttempt,
    app_qr: &Arc<Mutex<Option<Vec<u8>>>>,
    link_holder: &Arc<Mutex<Option<String>>>,
    // seconds since this challenge was issued; 0 for a brand-new one
    age_seconds: u64,
) {
    if attempt.qr_png.is_empty() {
        // A resumed challenge carries no bytes: reuse the PNG written when it
        // was created, so `GET /api/qr` keeps working across a restart.
        let existing = app_qr_dir().join("login-qr.png");
        match std::fs::read(&existing) {
            Ok(bytes) if !bytes.is_empty() => {
                // Also recover the encoded content so the helper file stays in
                // step with the image.
                if let Ok((Some(content), _)) = qr::console_qr(&bytes) {
                    let _ = std::fs::write(
                        app_qr_dir().join("login-qr-content.txt"),
                        format!("{content}\n"),
                    );
                }
                *app_qr.lock().unwrap() = Some(bytes);
            }
            _ => eprintln!("(resumed challenge has no PNG on disk)"),
        }
        let link = attempt.login_link();
        println!("登录链接 / login link: {link}（签发 {age_seconds} 秒前）");
        let _ = std::fs::write(app_qr_dir().join("login-link.txt"), format!("{link}\n"));
        *link_holder.lock().unwrap() = Some(link);
        return;
    }
    match qr::console_qr(&attempt.qr_png) {
        Ok((content, art)) => {
            println!("\n== 微信扫码登录 / scan to log in ==");
            if let Some(content) = content {
                println!("二维码内容 / QR content: {content}");
            }
            println!("{art}");
        }
        Err(e) => println!("(cannot render the QR here: {e})"),
    }
    let link = attempt.login_link();
    println!("登录链接 / login link: {link}（签发 {age_seconds} 秒前）");
    let _ = std::fs::write(app_qr_dir().join("login-link.txt"), format!("{link}\n"));
    *link_holder.lock().unwrap() = Some(link);
    let _ = std::fs::write(app_qr_dir().join("login-qr.png"), &attempt.qr_png);
    if let Ok((Some(content), _)) = qr::console_qr(&attempt.qr_png) {
        let _ = std::fs::write(app_qr_dir().join("login-qr-content.txt"), format!("{content}\n"));
    }
    println!(
        "二维码 PNG / QR png: {}",
        app_qr_dir().join("login-qr.png").display()
    );
    *app_qr.lock().unwrap() = Some(attempt.qr_png.clone());
}

fn app_qr_dir() -> PathBuf {
    let dir = PathBuf::from(".wxapi");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

/// Log out for real: tell the service, then forget the credentials locally.
/// Without this the phone keeps listing this client as a logged-in device and
/// the saved session stays on disk.
pub async fn logout(State(app): State<App>) -> Json<Value> {
    let server = app.client.logout().await;
    let (confirmed, error) = match &server {
        Ok(()) => (true, Value::Null),
        Err(e) => (false, json!(format!("{e:#}"))),
    };
    app.client.forget_account();
    let removed = std::fs::remove_file(app.store.account_path()).is_ok();
    // The challenge is *not* cleared: a login attempt may still be polling it,
    // and dropping the persisted copy would lose the resume point while the link
    // in status kept pointing at it.
    app.store.clear_pending();
    *app.state.lock().unwrap() = LocalState::default();
    app.shutdown
        .store(true, std::sync::atomic::Ordering::Relaxed);
    Json(json!({
        "logged_out": true,
        "server_confirmed": confirmed,
        "error": error,
        "credentials_removed": removed,
    }))
}

/// Live feed of everything the sync loop stores: one SSE event per message.
///
/// ```text
/// curl -N http://127.0.0.1:8765/api/events
/// ```
///
/// The first event is `ready`; each message follows as `message` with the same
/// fields as `GET /api/messages`. `lagged` means a slow reader missed events -
/// fall back to `/api/messages` for the gap.
pub async fn events(
    State(app): State<App>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let ready = tokio_stream::once(Ok(Event::default()
        .event("ready")
        .data(json!({ "ok": true, "logged_in": app.client.account().is_some() }).to_string())));
    let live = BroadcastStream::new(app.events.subscribe()).map(|item| {
        let payload = match item {
            Ok(value) => value.to_string(),
            Err(_) => json!({ "type": "lagged" }).to_string(),
        };
        Ok(Event::default().event("message").data(payload))
    });
    Sse::new(ready.chain(live)).keep_alive(KeepAlive::default())
}

pub async fn status(State(app): State<App>) -> Json<Value> {
    let account = app.client.account();
    let last_at = app.last_sync.load(std::sync::atomic::Ordering::Relaxed);
    let last_sync_age: Value = if last_at == 0 {
        Value::Null
    } else {
        json!(wire_time().saturating_sub(last_at))
    };
    let state = app.state.lock().unwrap().clone();
    Json(json!({
        "logged_in": account.is_some(),
        "uin": account.as_ref().map(|a| a.uin),
        "own_username": account.as_ref().map(|a| a.own_username.clone()),
        "contacts": state.contacts.len(),
        "chats": state.chats.len(),
        "sync_cursor_bytes": state.cursor.len(),
        "login_link": app.login_link.lock().unwrap().clone(),
        "login_phase": *app.login_phase.lock().unwrap(),
        "last_sync_age_seconds": last_sync_age,
        "sync_failures": app.sync_failures.load(std::sync::atomic::Ordering::Relaxed),
        // An approved-but-unexchanged login on disk: a restart finishes it with
        // no new scan, so it is worth seeing from outside.
        "pending_auth": app.store.load_pending().is_some(),
        // The code is only good for about three minutes, so a caller can check
        // freshness instead of guessing.
        "challenge_age_seconds": app
            .store
            .load_qr()
            .map(|qr| qr.age_seconds(wire_time())),
        "device_name": device_name(),
    }))
}

/// The current challenge as a PNG, labelled as one - otherwise a browser offers
/// to download it instead of showing it.
pub async fn qr_png_handler(
    State(app): State<App>,
) -> Result<([(axum::http::HeaderName, &'static str); 1], Vec<u8>), (StatusCode, String)> {
    let png = app
        .qr_png
        .lock()
        .unwrap()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "no QR issued".into()))?;
    Ok(([(axum::http::header::CONTENT_TYPE, "image/png")], png))
}

#[derive(Deserialize)]
pub struct RefreshQuery {
    #[serde(default)]
    pub refresh: bool,
}

/// Re-run the read-only verification on demand. Sends no messages, so it is
/// safe to call at any time - useful after a restart, or to check again without
/// restarting the process.
pub async fn selftest(State(app): State<App>) -> Result<Json<Value>, (StatusCode, String)> {
    if app.client.account().is_none() {
        return Err((StatusCode::BAD_GATEWAY, "not logged in".into()));
    }
    self_check(&app.client, &app.state, &app.store).await;
    let state = app.state.lock().unwrap();
    Ok(Json(json!({
        "contacts": state.contacts.len(),
        "chats": state.chats.len(),
        "messages": state.messages.len(),
        "cursor_bytes": state.cursor.len(),
    })))
}

pub async fn contacts(
    State(app): State<App>,
    Query(query): Query<RefreshQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if query.refresh || app.state.lock().unwrap().contacts.is_empty() {
        refresh_contacts(&app).await?;
    }
    let state = app.state.lock().unwrap();
    Json(json!(state
        .contacts
        .iter()
        .map(|c| json!({
            "username": c.username,
            "display": c.display(),
            "nickname": c.nickname,
            "remark": c.remark,
            "is_group": c.is_group,
        }))
        .collect::<Vec<_>>()))
    .pipe(Ok)
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

fn to_stored(record: wxproto::wire::Contact) -> StoredContact {
    StoredContact {
        username: record.username,
        nickname: record.nickname,
        remark: record.remark,
        is_group: record.is_group,
    }
}

/// Fetch the address book.
///
/// The `contactsync` stream is tried first: a handful of pages, versus one
/// `getcontact` call per two identities - on a real address book that is
/// hundreds of tiny requests against an account shared with the official
/// client. The per-identity walk stays as a fallback in case it comes back
/// empty.
async fn hydrate_contacts(client: &Client) -> anyhow::Result<Vec<StoredContact>> {
    match client.sync_contacts(64).await {
        Ok(contacts) if !contacts.is_empty() => {
            println!("通讯录：contactsync 一次拿到 {} 条", contacts.len());
            return Ok(with_catalog(client, contacts).await);
        }
        Ok(_) => eprintln!("contactsync 返回空，回退到 initcontact 遍历"),
        Err(e) => eprintln!("contactsync 失败（{e:#}），回退到 initcontact 遍历"),
    }
    let identities = client.contact_identities(64).await?;
    let total = identities.len();
    let debug = std::env::var_os("WXPROTO_DEBUG_CONTACT").is_some();
    if debug {
        eprintln!("initcontact: {total} identities");
    }
    let mut contacts = Vec::new();
    for (index, chunk) in identities.chunks(2).enumerate() {
        if index > 0 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        if index % 50 == 0 && index > 0 {
            println!("  通讯录 {}/{} …", index * 2, total);
        }
        match client.lookup_contacts(chunk).await {
            Ok(records) => {
                if debug {
                    eprintln!("lookup {index}: asked {} got {}", chunk.len(), records.len());
                }
                contacts.extend(records.into_iter().map(to_stored));
            }
            Err(e) => eprintln!("lookup {index}: {e:#}"),
        }
    }
    Ok(contacts)
}

/// Add the group catalog to whatever the address book gave us.
///
/// A group the account is in is not guaranteed to be in the contact list, and the
/// catalog is the call that lists them, so `/api/groups` and sending to a room by
/// name do not depend on the address book being complete.
async fn with_catalog(client: &Client, contacts: Vec<wxproto::wire::Contact>) -> Vec<StoredContact> {
    let mut stored: Vec<StoredContact> = contacts.into_iter().map(to_stored).collect();
    match client.sync_chatrooms(8).await {
        Ok(groups) if !groups.is_empty() => {
            let mut known: std::collections::HashSet<String> =
                stored.iter().map(|c| c.username.clone()).collect();
            let mut added = 0;
            for group in groups {
                if known.insert(group.username.clone()) {
                    stored.push(to_stored(group));
                    added += 1;
                }
            }
            println!("群目录：新增 {added} 个群（共 {} 条联系人/群）", stored.len());
        }
        Ok(_) => {}
        Err(e) => eprintln!("群目录失败（{e:#}），只用通讯录"),
    }
    stored
}

async fn refresh_contacts(app: &App) -> Result<(), (StatusCode, String)> {
    let mut contacts = hydrate_contacts(&app.client).await.map_err(err)?;

    // A group the account is in is not guaranteed to be in the address book - this
    // account's `initcontact` returns four contacts and none of them is the room it
    // is actually chatting in. The chat list knows those rooms, so fold them in;
    // otherwise `/api/groups` is empty and sending to a room by name cannot resolve.
    {
        let state = app.state.lock().unwrap();
        let known: std::collections::HashSet<String> =
            contacts.iter().map(|c| c.username.clone()).collect();
        for chat in &state.chats {
            if chat.is_group && !known.contains(&chat.peer) {
                contacts.push(wxproto::media::StoredContact {
                    username: chat.peer.clone(),
                    nickname: Some(chat.display.clone()),
                    remark: None,
                    is_group: true,
                });
            }
        }
    }

    let mut state = app.state.lock().unwrap();
    state.contacts = contacts;
    state.persist(&app.store);
    Ok(())
}

pub async fn groups(State(app): State<App>) -> Json<Value> {
    if app.state.lock().unwrap().contacts.is_empty() {
        let _ = refresh_contacts(&app).await;
    }
    let state = app.state.lock().unwrap();
    Json(json!(state
        .contacts
        .iter()
        .filter(|c| c.is_group)
        .map(|c| json!({"peer": c.username, "display": c.display()}))
        .collect::<Vec<_>>()))
}

#[derive(Deserialize)]
pub struct PeerQuery {
    pub peer: String,
}

/// Live group roster from `getchatroommemberdetail`.
pub async fn room(
    State(app): State<App>,
    Query(query): Query<PeerQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let peer = resolve(&app, &query.peer)?;
    let roster = app.client.room_members(&peer, 0).await.map_err(err)?;
    let members: Vec<Value> = roster
        .members
        .iter()
        .zip(roster.display_names.iter())
        .map(|(username, display)| json!({"username": username, "display": display}))
        .collect();
    let member_count = members.len();
    Ok(Json(json!({
        "peer": peer,
        "version": roster.version,
        "members": members,
        "member_count": member_count,
        "owner": roster.owner,
        "admins": roster.admins,
        "replace_admins": roster.replace_admins,
    })))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    pub peer: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    50
}

/// Local message history folded out of sync (not a server-side lookup).
pub async fn history(
    State(app): State<App>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let peer = resolve(&app, &query.peer)?;
    let limit = query.limit.clamp(1, 1000);
    let state = app.state.lock().unwrap();
    let messages: Vec<Value> = state
        .messages
        .iter()
        .filter(|m| m.peer == peer)
        .rev()
        .take(limit)
        .map(|m| {
            json!({
                "from": m.from,
                "outgoing": m.outgoing,
                "type": m.message_type,
                "text": m.text,
                "at": m.at,
            })
        })
        .collect();
    Ok(Json(json!({"peer": peer, "messages": messages})))
}

pub async fn chats(State(app): State<App>) -> Json<Value> {
    let state = app.state.lock().unwrap();
    let chats: Vec<Value> = state
        .chats
        .iter()
        .map(|c| {
            json!({
                "peer": c.peer,
                "display": c.display,
                "unread": c.unread,
                "last_text": c.last_text,
                "last_at": c.last_at,
                "is_group": c.is_group,
            })
        })
        .collect();
    Json(json!({ "chats": chats }))
}

#[axum::debug_handler]
pub async fn sync(State(app): State<App>) -> Result<Json<Value>, (StatusCode, String)> {
    let cursor = app.state.lock().unwrap().cursor.clone();
    let (messages, cursor) = app.client.sync_all(&cursor, 8).await.map_err(err)?;
    let count = messages.len();
    {
        let mut state = app.state.lock().unwrap();
        state.ingest(&messages);
        state.cursor = cursor;
        state.persist(&app.store);
    }
    Ok(Json(json!({ "new_messages": count })))
}

#[derive(Deserialize)]
pub struct TextBody {
    pub to: String,
    pub text: String,
}

pub async fn send_text(
    State(app): State<App>,
    Json(body): Json<TextBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let receipt = app.client.send_text(&to, &body.text).await.map_err(err)?;
    Ok(Json(json!({ "to": to, "receipt": receipt })))
}

#[derive(Deserialize)]
pub struct ProbeBody {
    /// Upload this local file…
    #[serde(default)]
    pub path: Option<String>,
    /// …or download this URL first, the same way the send handlers do.
    #[serde(default)]
    pub url: Option<String>,
    /// Destination only affects the CDN `touser`; any identity works.
    #[serde(default)]
    pub to: Option<String>,
    /// Keep the downloaded copy.
    #[serde(default)]
    pub keep: bool,
}

/// Upload the media and report what the CDN returned, sending no message.
pub async fn probe_image(
    State(app): State<App>,
    Json(body): Json<ProbeBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = match body.to.clone() {
        Some(to) => resolve(&app, &to)?,
        None => app
            .client
            .account()
            .map(|a| a.own_username)
            .ok_or_else(|| (StatusCode::BAD_GATEWAY, "not logged in".into()))?,
    };
    let media_body = MediaBody {
        thumb: None,
        to: String::new(),
        path: body.path.clone(),
        url: body.url.clone(),
        seconds: None,
        duration_ms: None,
        keep: body.keep,
    };
    let (path, temporary) = media_source(&app, &media_body).await?;
    let report = media::probe_image(&app.client, &to, path.as_path())
        .await
        .map_err(err);
    if temporary {
        let _ = std::fs::remove_file(&path);
    }
    let report = report?;
    Ok(Json(json!({ "to": to, "report": report })))
}

#[derive(Deserialize)]
pub struct MediaBody {
    pub to: String,
    /// A local file…
    #[serde(default)]
    pub path: Option<String>,
    /// …or a URL the service downloads into `<state-dir>/incoming/` first.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub seconds: Option<u32>,
    /// Optional JPEG shown in the recipient's bubble before the video downloads. Without
    /// it the video arrives with a black thumbnail.
    #[serde(default)]
    pub thumb: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u32>,
    /// Keep the downloaded copy instead of deleting it after the send.
    #[serde(default)]
    pub keep: bool,
}

/// Where the bytes come from: a path as given, or a URL downloaded into the
/// state dir. The bool says whether the file is ours to delete afterwards.
async fn media_source(app: &App, body: &MediaBody) -> Result<(PathBuf, bool), (StatusCode, String)> {
    match (&body.url, &body.path) {
        (Some(url), _) if !url.trim().is_empty() => {
            let dir = app.store.root().join("incoming");
            let got = fetch::download(url, &dir, fetch::MAX_BYTES)
                .await
                .map_err(|e| (StatusCode::BAD_GATEWAY, format!("download failed: {e:#}")))?;
            Ok((got.path, !body.keep))
        }
        (None, Some(path)) if !path.trim().is_empty() => Ok((PathBuf::from(path), false)),
        _ => Err((
            StatusCode::BAD_REQUEST,
            "give either \"path\" or \"url\"".into(),
        )),
    }
}

pub async fn send_image(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let (path, temporary) = media_source(&app, &body).await?;
    let outcome = media::send_image(&app.client, &to, path.as_path())
        .await
        .map_err(err);
    if temporary {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Json(json!({
        "to": to,
        "result": outcome?,
        "source": path.display().to_string(),
    })))
}

pub async fn send_video(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let seconds = body.seconds.unwrap_or(3);
    let (path, temporary) = media_source(&app, &body).await?;
    let thumb_bytes = match body.thumb.as_deref() {
        Some(thumb) => Some(
            std::fs::read(thumb)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("cannot read thumbnail: {e}")))?,
        ),
        None => None,
    };
    let outcome = media::send_video(&app.client, &to, path.as_path(), seconds, thumb_bytes.as_deref())
        .await
        .map_err(err);
    if temporary {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Json(json!({
        "to": to,
        "result": outcome?,
        "source": path.display().to_string(),
    })))
}

/// Send a file attachment: any file, up to the descriptor bound without a reservation.
pub async fn send_file(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let (path, temporary) = media_source(&app, &body).await?;
    let outcome = media::send_file(&app.client, &to, path.as_path())
        .await
        .map_err(err);
    if temporary {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Json(json!({
        "to": to,
        "result": outcome?,
        "source": path.display().to_string(),
    })))
}

pub async fn send_voice(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let duration = body.duration_ms.unwrap_or(3000);
    let (path, temporary) = media_source(&app, &body).await?;
    let outcome = media::send_voice(&app.client, &to, path.as_path(), duration)
        .await
        .map_err(err);
    if temporary {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Json(json!({
        "to": to,
        "result": outcome?,
        "source": path.display().to_string(),
    })))
}

/// Turn a user-supplied name into an identity.
///
/// The address book first. Failing that, an identity the sync stream has already
/// shown us is accepted as-is - otherwise a caller who knows the exact wxid of
/// someone they have been chatting with is told the contact does not exist. A
/// group id is accepted outright, since a room need not be in the address book
/// at all.
fn resolve(app: &App, target: &str) -> Result<String, (StatusCode, String)> {
    let state = app.state.lock().unwrap();
    if let Some(username) = state.resolve(target) {
        return Ok(username);
    }
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty recipient".into()));
    }
    if wxproto::wire::is_group_id(trimmed)
        || state.chats.iter().any(|c| c.peer == trimmed)
        || state.messages.iter().any(|m| m.peer == trimmed)
    {
        return Ok(trimmed.to_string());
    }
    Err((
        StatusCode::NOT_FOUND,
        format!("no contact matches {target:?}; call GET /api/contacts?refresh=1 first"),
    ))
}

/// Append `contact` unless a contact with the same identity is already ranked.
fn push_unique<'a>(ranked: &mut Vec<&'a StoredContact>, contact: &'a StoredContact) {
    if !ranked.iter().any(|c| c.username == contact.username) {
        ranked.push(contact);
    }
}

pub fn err<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, e.to_string())
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

/// The name this process reports to WeChat. The phone shows it on the login
/// card and in 登录设备管理, so it should look like an ordinary desktop instead
/// of the process name.
static DEVICE_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn device_name() -> &'static str {
    DEVICE_NAME.get().map(String::as_str).unwrap_or("")
}

fn set_device_name(name: &str) {
    let _ = DEVICE_NAME.set(name.to_string());
}

/// A plausible desktop name, e.g. "Alex's MacBookPro".
/// The machine's own name when the host has one, else a plausible desktop name: a
/// phone listing "MY-PC" reads better than "Mia's MacBookPro" on a machine that is
/// not one.
fn default_device_name() -> String {
    if let Ok(host) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        let host = host.trim().to_string();
        if !host.is_empty() && host.len() <= 64 && !host.contains('\0') {
            return host;
        }
    }
    random_device_name()
}

/// A plausible desktop name, e.g. "Alex's MacBookPro". Used by the single
/// account resolver and as the service's per-install default.
pub fn random_device_name() -> String {
    const NAMES: &[&str] = &[
        "Alex", "Cindy", "Daniel", "Eric", "Fiona", "Grace", "Henry", "Ivan", "Jason", "Kevin",
        "Leo", "Lily", "Mia", "Nora", "Oscar", "Ryan", "Sam", "Sophie", "Tony", "Vera",
    ];
    const MACHINES: &[&str] = &["MacBookPro", "MacBook Pro", "Mac mini", "computer"];
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seed = nanos ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let name = NAMES[(seed % NAMES.len() as u64) as usize];
    let machine = MACHINES[((seed >> 32) % MACHINES.len() as u64) as usize];
    format!("{name}'s {machine}")
}

/// `--device-name` > `WXAPI_DEVICE_NAME` > the name this state dir settled on
/// before > a fresh random one, which is then remembered so a restart keeps it.
fn resolve_device_name(state_dir: &std::path::Path, cli_name: Option<String>) -> String {
    let path = state_dir.join("device-name.txt");
    let usable = |name: &str| {
        let name = name.trim();
        !name.is_empty() && name.len() <= 255 && !name.contains('\0')
    };
    let mut chosen = None;
    if let Some(name) = cli_name.filter(|n| usable(n)) {
        chosen = Some(name.trim().to_string());
    }
    if chosen.is_none() {
        if let Ok(name) = std::env::var("WXAPI_DEVICE_NAME") {
            if usable(&name) {
                chosen = Some(name.trim().to_string());
            }
        }
    }
    if chosen.is_none() {
        if let Ok(saved) = std::fs::read_to_string(&path) {
            if usable(&saved) {
                chosen = Some(saved.trim().to_string());
            }
        }
    }
    let name = chosen.unwrap_or_else(default_device_name);
    let _ = std::fs::create_dir_all(state_dir);
    if std::fs::read_to_string(&path).ok().as_deref().map(str::trim) != Some(name.as_str()) {
        let _ = std::fs::write(&path, format!("{name}\n"));
    }
    name
}

struct Cli {
    state_dir: PathBuf,
    port: u16,
    long_host: Option<String>,
    short_host: Option<String>,
    /// Device name shown on the phone. Default: a random "<Name>'s MacBookPro".
    device_name: Option<String>,
    /// 设备类型 reported in every request. Default: the Linux profile.
    device_type: Option<String>,
    /// After login: read-only self check, then one text to `contact`.
    verify: bool,
    contact: String,
    /// After the text: probe the CDN upload and send this image too.
    media: Option<String>,
    /// After the text: also send a synthesised image and voice note, so one scan
    /// covers more than text.
    self_media: bool,
    /// The video to send, named explicitly. It used to be harvested from the WeChat
    /// cache, which sent a real clip out of the user's history as a test fixture.
    video: Option<String>,
}

fn parse_cli() -> Cli {
    let mut state_dir = PathBuf::from("state");
    let mut port = 8765u16;
    let mut long_host = None;
    let mut short_host = None;
    let mut device_name = None;
    let mut device_type = None;
    let mut verify = false;
    let mut contact = "张三".to_string();
    let mut media = None;
    let mut video = None;
    let mut self_media = true;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" if i + 1 < args.len() => {
                state_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(port);
                i += 2;
            }
            "--long-host" if i + 1 < args.len() => {
                long_host = Some(args[i + 1].clone());
                i += 2;
            }
            "--short-host" if i + 1 < args.len() => {
                short_host = Some(args[i + 1].clone());
                i += 2;
            }
            "--device-name" if i + 1 < args.len() => {
                device_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--device-type" if i + 1 < args.len() => {
                device_type = Some(args[i + 1].clone());
                i += 2;
            }
            "--verify" => {
                verify = true;
                i += 1;
            }
            "--contact" if i + 1 < args.len() => {
                contact = args[i + 1].clone();
                i += 2;
            }
            "--text-only" => self_media = false,
        "--self-media" => self_media = true,
        // The video must be named explicitly. It used to be taken from the WeChat
        // cache ("the smallest mp4 found"), which sent a real clip out of the user's
        // own history as though it were a test fixture. Never again.
        "--video" if i + 1 < args.len() => {
            video = Some(args[i + 1].clone());
            i += 2;
        }
        "--media" if i + 1 < args.len() => {
                media = Some(args[i + 1].clone());
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "wxapi [--state-dir DIR] [--port PORT] [--long-host H] [--short-host H]\n\
                     \t[--device-name NAME] [--device-type TYPE] [--verify] [--contact NAME] [--media IMAGE]
	[--text-only] [--video FILE]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument {other}");
                i += 1;
            }
        }
    }
    Cli {
        state_dir,
        port,
        long_host,
        short_host,
        device_name,
        device_type,
        verify,
        contact,
        media,
        self_media,
        video,
    }
}

#[cfg(windows)]
extern "system" {
    fn SetConsoleOutputCP(code_page: u32) -> i32;
}

/// A Windows console defaults to a local code page, which mangles the UTF-8 the
/// banner is written in. Switch the console itself to UTF-8.
fn enable_utf8_console() {
    #[cfg(windows)]
    unsafe {
        SetConsoleOutputCP(65001);
    }
}

/// Program entry point, kept here so the binary is a three-line wrapper.
#[tokio::main]
pub async fn main() -> Result<()> {
    enable_utf8_console();
    init_client_version_from_env()?;
    init_proxy_from_env()?;
    // Rust block-buffers stdout when it is not a terminal, so a redirected log
    // lags behind by whole buffers - which makes a scripted run read stale lines.
    // A cheap flusher keeps it live.
    std::thread::spawn(|| loop {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_millis(300));
    });
    let cli = parse_cli();
    if let Some(kind) = cli.device_type.clone() {
        wxproto::client::set_default_device_type(&kind)?;
        println!("设备类型 / device type: {kind}（下一次登录生效）");
    }
    let name = resolve_device_name(&cli.state_dir, cli.device_name.clone());
    set_device_name(&name);
    println!("设备名 / device name: {name}");
    let (state_dir, port) = (cli.state_dir, cli.port);
    let store = AccountStore::new(&state_dir);
    let timeout = Duration::from_secs(30);

    // Always start unbound: `ensure_login` owns the saved-account, renewal,
    // pending-approval and QR paths in one place.
    let client = Client::new(timeout);
    if let (Some(long), Some(short)) = (&cli.long_host, &cli.short_host) {
        println!("固定机房 / pinned hosts: {long} + {short}");
        client.set_hosts(long, short)?;
    }
    // Touch the store early so a missing directory is not a surprise later.
    let _ = store.root();

    let own = client.account().map(|a| a.own_username).unwrap_or_default();
    let state = Arc::new(Mutex::new(LocalState::load(&store, &own)));
    // The installation device is pinned before anything else, so every QR
    // challenge and every restart reports the same identity.
    let device = pinned_device(&store, cli.device_type.as_deref())?;
    println!(
        "手机上将显示 / the phone will list this login as: 「{}」({}){}",
        device_name(),
        // Print what the pinned device actually reports, not the compile-time
        // default: the pin in state/ is what every request carries.
        device.device_type.clone(),
        if cli.device_name.is_some() || cli.device_type.is_some() {
            ""
        } else {
            "  —— 想改的话，请在扫码前用 --device-name / --device-type"
        }
    );
    println!(
        "设备标识 / device id: {}…（{}，已随 state 目录固定）",
        device
            .device_id
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        device.device_type
    );
    client.set_device(device);

    let verify_cfg = (
        cli.verify,
        cli.contact.clone(),
        cli.media.clone(),
        cli.video.clone(),
        cli.self_media,
    );
    let qr_png = Arc::new(Mutex::new(None::<Vec<u8>>));
    let login_link = Arc::new(Mutex::new(None::<String>));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let login_phase: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    let last_sync = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sync_failures = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let app = App {
        client: client.clone(),
        store: store.clone(),
        state: state.clone(),
        qr_png: qr_png.clone(),
        login_link: login_link.clone(),
        shutdown: shutdown.clone(),
        login_phase: login_phase.clone(),
        last_sync: last_sync.clone(),
        sync_failures: sync_failures.clone(),
        events: tokio::sync::broadcast::channel(512).0,
    };

    // Watch the state dir as well, so a session another copy of this binary
    // writes is picked up instead of needing a restart.
    {
        let client = client.clone();
        let store = store.clone();
        let state = state.clone();
        tokio::spawn(async move { watch_account(client, store, state).await });
    }

    // Serve first, log in in the background: the API is reachable while the
    // user is still walking to their phone.
    {
        let client = client.clone();
        let store = store.clone();
        let state = state.clone();
        let app_qr = qr_png.clone();
        let app_link = login_link.clone();
        let events_tx = app.events.clone();
        tokio::spawn(async move {
            if let Err(e) = run_session(
                client,
                store,
                state,
                app_qr,
                app_link,
                login_phase,
                shutdown,
                verify_cfg,
                last_sync,
                sync_failures,
                events_tx,
            )
            .await
            {
                eprintln!("session ended: {e:#}");
            }
        });
    }

    let router = router(app);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("HTTP API: http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router).await?;
    Ok(())
}

/// The route table. Split out so a test can drive it over real HTTP: the paths
/// are what a caller types, and a typo here would otherwise only show up when
/// someone called it.
pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(|| async { "wxapi: WeChat native protocol HTTP API\n" }))
        .route("/api/status", get(status))
        .route("/api/qr", get(qr_png_handler))
        .route("/api/contacts", get(contacts))
        .route("/api/chats", get(chats))
        .route("/api/groups", get(groups))
        .route("/api/room", get(room))
        .route("/api/messages", get(history))
        .route("/api/sync", post(sync))
        .route("/api/selftest", post(selftest))
        .route("/api/send/text", post(send_text))
        .route("/api/send/image", post(send_image))
        .route("/api/send/video", post(send_video))
        .route("/api/send/voice", post(send_voice))
        .route("/api/send/file", post(send_file))
        .route("/api/probe/image", post(probe_image))
        .route("/api/logout", post(logout))
        .route("/api/events", get(events))
        .with_state(app)
}

/// Read-only proof that the account works, printed once after login. Sends
/// nothing, so it is safe to run before touching a contact.
pub async fn self_check(client: &Client, state: &Arc<Mutex<LocalState>>, store: &AccountStore) {
    println!("-- 只读自检 / read-only self check --");
    match hydrate_contacts(client).await {
        Ok(contacts) => {
            println!("联系人明细: {} 个", contacts.len());
            let hit = contacts
                .iter()
                .filter(|c| c.display().contains("张三") || c.username == "张三")
                .count();
            println!("名为“张三”的条目: {hit}");
            let mut guard = state.lock().unwrap();
            guard.contacts = contacts;
            guard.persist(store);
        }
        Err(e) => eprintln!("通讯录自检失败 / contacts: {e:#}"),
    }
    let cursor = state.lock().unwrap().cursor.clone();
    match client.sync(&cursor).await {
        Ok(batch) => {
            // The command-id histogram is the fastest way to tell whether the
            // server is answering a sync at all, and which kinds of command it
            // sends: 5 is AddMsg, 2/4 are contact changes, 51 read controls.
            let mut histogram: std::collections::BTreeMap<i32, usize> =
                std::collections::BTreeMap::new();
            for command in &batch.commands {
                *histogram.entry(command.id).or_insert(0) += 1;
            }
            println!(
                "同步自检: {} 条命令, cursor {} -> {} 字节, continuation={}, 命令号分布 {:?}",
                batch.commands.len(),
                cursor.len(),
                batch.cursor.len(),
                batch.continuation,
                histogram
            );
            let own = state.lock().unwrap().own_username.clone();
            let mut messages = Vec::new();
            for command in &batch.commands {
                if command.id == 5 {
                    if let Ok(message) = wxproto::wire::decode_add_message(&command.payload, &own)
                    {
                        messages.push(message);
                    }
                }
            }
            println!("  其中可解析的聊天消息: {} 条", messages.len());
            let mut guard = state.lock().unwrap();
            guard.ingest(&messages);
            guard.cursor = batch.cursor;
            guard.persist(store);
        }
        Err(e) => eprintln!("同步自检失败 / sync: {e:#}"),
    }
    // A heartbeat carries the sync cursor and asks the service how often it
    // wants to hear from us. Read-only: it sends no messages.
    let cursor = state.lock().unwrap().cursor.clone();
    match client.heartbeat(&cursor).await {
        Ok(hint) => println!(
            "心跳自检 / heartbeat ok: 服务端建议间隔 {}s, selector {}（我们目前每 8s 同步一次）",
            hint.next_interval, hint.selector
        ),
        Err(e) => eprintln!("心跳自检失败 / heartbeat failed: {e:#}"),
    }

    media_self_check(client).await;
    println!("-- 自检结束 / self check done --");
}

/// Exercise the media path as far as it goes without sending anything.
///
/// A synthesised PNG goes through `getcdndns`, endpoint selection, AES-128-ECB,
/// chunking and the `/uploadv3` reply; a synthesised tone goes through the SILK
/// encoder. Only `uploadmsgimg` (the actual message) is left unproven, so the
/// first real image is not also the first test of the CDN.
pub async fn media_self_check(client: &Client) {
    println!("-- CDN 上传自检（不发消息）/ CDN self check, sends nothing --");
    let Some(own) = client.account().map(|a| a.own_username) else {
        println!("  未登录，跳过 / not logged in");
        return;
    };

    let path = app_qr_dir().join("selftest-image.png");
    if let Err(e) = image::DynamicImage::new_rgb8(640, 480).save(&path) {
        eprintln!("  无法生成自检图片 / cannot write the test image: {e}");
        return;
    }
    match wxproto::media::probe_image(client, &own, &path).await {
        Ok(report) => println!(
            "  CDN 上传自检通过 / probe ok: {}",
            serde_json::to_string(&report).unwrap_or_default()
        ),
        Err(e) => eprintln!("  CDN 上传自检失败 / probe failed: {e:#}"),
    }

    // 1 second of a tone at 16 kHz mono, straight into the SILK encoder.
    let pcm: Vec<i16> = (0..16_000)
        .map(|i| ((i as f64 * 0.05).sin() * 8_000.0) as i16)
        .collect();
    match wxproto::silk::encode_pcm(&pcm) {
        Ok(bytes) => println!(
            "  SILK 编码自检 / encoder ok: {} 字节, 1 秒样本, 头部 {:02x?}",
            bytes.len(),
            &bytes[..bytes.len().min(10)]
        ),
        Err(e) => eprintln!("  SILK 编码自检失败 / encoder failed: {e:#}"),
    }
}

/// A small gradient, so the thumbnail is not a flat colour.
fn synthesized_image(path: &std::path::Path) -> Result<()> {
    let image = image::RgbImage::from_fn(640, 480, |x, y| {
        image::Rgb([x as u8, y as u8, (x / 2 + y / 2) as u8])
    });
    image::DynamicImage::ImageRgb8(image).save_with_format(path, image::ImageFormat::Png)?;
    Ok(())
}

/// The smallest `.mp4` under the known WeChat data roots.
///
/// Video is the one payload that cannot be synthesised here - a real mp4 is
/// needed for the phone to play it - and the account already has some cached
/// ones from the official client, so the smallest is used.
/// A path a human can recognise: the home prefix folded to `~`, because the cached
/// file name on its own is a hash and the user cannot tell which video went out.
fn short_path(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        if let Some(rest) = text.strip_prefix(&home) {
            return format!("~{}", rest);
        }
    }
    text
}

/// Duration in seconds from the `mvhd` atom, so the message metadata is honest.
fn mp4_duration_seconds(path: &std::path::Path) -> Option<u32> {
    let bytes = std::fs::read(path).ok()?;
    let at = bytes.windows(4).position(|w| w == b"mvhd")?;
    let version = *bytes.get(at + 4)?;
    let (timescale, duration) = match version {
        0 => (
            u32::from_be_bytes(bytes.get(at + 16..at + 20)?.try_into().ok()?) as u64,
            u32::from_be_bytes(bytes.get(at + 20..at + 24)?.try_into().ok()?) as u64,
        ),
        1 => (
            u32::from_be_bytes(bytes.get(at + 24..at + 28)?.try_into().ok()?) as u64,
            u64::from_be_bytes(bytes.get(at + 28..at + 36)?.try_into().ok()?) as u64,
        ),
        _ => return None,
    };
    if timescale == 0 || duration == 0 {
        return None;
    }
    Some(((duration / timescale).clamp(1, 600)) as u32)
}

/// One second of a 440 Hz tone at 16 kHz mono, encoded as SILK.
fn synthesized_voice(path: &std::path::Path) -> Result<()> {
    let pcm: Vec<i16> = (0..16_000)
        .map(|i| ((i as f64 * 2.0 * std::f64::consts::PI * 440.0 / 16_000.0).sin() * 8_000.0) as i16)
        .collect();
    let silk = wxproto::silk::encode_pcm(&pcm)?;
    std::fs::write(path, silk)?;
    Ok(())
}

/// After the sends: sync once more and look for our own message in the chat
/// list. A receipt proves the request was accepted; this proves the conversation
/// actually carries it, which is the round trip the user cares about.
async fn confirm_round_trip(
    client: &Client,
    state: &Arc<Mutex<LocalState>>,
    store: &AccountStore,
    target: &str,
    sent_text: &str,
) {
    let cursor = state.lock().unwrap().cursor.clone();
    match client.sync_all(&cursor, 4).await {
        Ok((messages, cursor)) => {
            let mut guard = state.lock().unwrap();
            guard.ingest(&messages);
            guard.cursor = cursor;
            guard.persist(store);
            let row = guard.chats.iter().find(|c| c.peer == target).map(|c| {
                (c.unread, c.last_text.clone(), c.is_group)
            });
            drop(guard);
            match row {
                Some((unread, last, is_group)) => println!(
                    "闭环确认 / round trip: 会话里已有该对象 (unread={unread}, is_group={is_group}, last={last:?}){}",
                    if last.contains(sent_text.trim()) || sent_text.trim().is_empty() {
                        ""
                    } else {
                        "（末条还不是我们刚发的，服务端可能稍后回传）"
                    }
                ),
                None => println!("闭环确认 / round trip: 会话列表里还没有 {target}（服务端可能稍后回传）"),
            }
        }
        Err(e) => eprintln!("闭环确认失败 / round trip sync failed: {e:#}"),
    }
}

/// Run the ordered walkthrough automatically once logged in: read-only self
/// check, then exactly one text to `contact`, then optionally one image.
/// Nothing else is touched, so a group is never reached by surprise.
pub async fn verify(
    client: &Client,
    state: &Arc<Mutex<LocalState>>,
    store: &AccountStore,
    contact: &str,
    media_path: Option<&str>,
    video_path: Option<&std::path::Path>,
    self_media: bool,
) {
    println!("\n===== 自动验收 / automated verification =====");
    self_check(client, state, store).await;

    let candidates: Vec<(String, String)> = {
        let guard = state.lock().unwrap();
        guard
            .resolve_matches(contact)
            .iter()
            .map(|c| (c.display().to_string(), c.username.clone()))
            .collect()
    };
    let Some((display, target)) = candidates.first().cloned() else {
        println!(
            "!! 通讯录里没找到 {:?}，先不发消息 / no contact matched, sending nothing",
            contact
        );
        return;
    };
    if candidates.len() > 1 {
        println!(
            "注意：{:?} 匹配到 {} 个，取第一个 / ambiguous, taking the first",
            contact,
            candidates.len()
        );
        for (display, username) in candidates.iter().take(5) {
            println!("    候选: {display} ({username})");
        }
    }
    println!("目标联系人 / target: {} ({})", display, target);

    let text = format!("[wxapi] 原生协议客户端已连通 ({})", wire_time());
    match client.send_text(&target, &text).await {
        Ok(receipt) if receipt.accepted => println!(
            "文本已发送并确认 / text accepted: id={:?} dest_ok={} client_id_ok={}",
            receipt.server_message_id, receipt.destination_matches, receipt.client_id_matches
        ),
        Ok(receipt) => println!("!! 文本被拒 / text rejected: {receipt:?}"),
        Err(e) => println!("!! 文本发送失败 / text failed: {e:#}"),
    }

    if self_media {
        // Two more messages, both generated here, so one scan covers text, image
        // and voice instead of text alone. Video needs a real mp4, so it stays
        // manual.
        let dir = app_qr_dir();
        let image_path = dir.join("selftest-send.png");
        let voice_path = dir.join("selftest-send.silk");
        match synthesized_image(&image_path) {
            Ok(()) => match media::send_image(client, &target, &image_path).await {
                Ok(outcome) if outcome.accepted => println!(
                    "图片已发送并确认 / image accepted: id={:?} {} 字节",
                    outcome.server_message_id, outcome.uploaded_bytes
                ),
                Ok(outcome) => println!("!! 图片被拒 / image rejected: {outcome:?}"),
                Err(e) => println!("!! 图片发送失败 / image failed: {e:#}"),
            },
            Err(e) => println!("!! 无法生成自检图片 / cannot synthesise the image: {e:#}"),
        }
        match video_path {
            Some(source) => {
                let seconds = mp4_duration_seconds(source).unwrap_or(5);
                match media::send_video(client, &target, source, seconds, None).await {
                    Ok(outcome) if outcome.accepted => println!(
                        "视频已发送并确认 / video accepted: id={:?} {seconds}s {} 字节（取自 {}）",
                        outcome.server_message_id,
                        outcome.uploaded_bytes,
                        short_path(source)
                    ),
                    Ok(outcome) => println!("!! 视频被拒 / video rejected: {outcome:?}"),
                    Err(e) => println!("!! 视频发送失败 / video failed: {e:#}"),
                }
            }
            None => println!(
                "（没指定 --video，跳过视频。测试素材不该从私人聊天缓存里抓，所以要显式给）：--video 片段.mp4"
            ),
        }

        match synthesized_voice(&voice_path) {
            Ok(()) => match media::send_voice(client, &target, &voice_path, 1_000).await {
                Ok(outcome) if outcome.accepted => println!(
                    "语音已发送并确认 / voice accepted: id={:?} {} 字节",
                    outcome.server_message_id, outcome.uploaded_bytes
                ),
                Ok(outcome) => println!("!! 语音被拒 / voice rejected: {outcome:?}"),
                Err(e) => println!("!! 语音发送失败 / voice failed: {e:#}"),
            },
            Err(e) => println!("!! 无法生成自检语音 / cannot synthesise the voice note: {e:#}"),
        }
    }

    if let Some(path) = media_path {
        let path = std::path::PathBuf::from(path);
        println!("-- CDN 上传 probe（不发消息）/ upload probe --");
        match media::probe_image(client, &target, &path).await {
            Ok(report) => println!("probe:\n{}", serde_json::to_string_pretty(&report).unwrap_or_default()),
            Err(e) => {
                println!("!! probe 失败，跳过图片发送 / probe failed: {e:#}");
                confirm_round_trip(client, state, store, &target, &text).await;
    println!("===== 验收结束 / done =====");
                return;
            }
        }
        println!("-- 真发图片 / sending the image --");
        match media::send_image(client, &target, &path).await {
            Ok(outcome) => println!("图片已发送并确认 / image accepted: {outcome:?}"),
            Err(e) => println!("!! 图片发送失败 / image failed: {e:#}"),
        }
    }
    confirm_round_trip(client, state, store, &target, &text).await;
    println!("===== 验收结束 / done =====");
}

fn wire_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Login, do the after-login work, sync until logged out, then go round again.
///
/// A logout clears the challenge and stops the sync loop, and the login loop
/// lives in `ensure_login` - so without this the process would sit with no
/// scannable code and a stale `login_link` in `status`, and only a restart could
/// log in again.
#[allow(clippy::too_many_arguments)]
pub async fn run_session(
    client: Client,
    store: AccountStore,
    state: Arc<Mutex<LocalState>>,
    app_qr: Arc<Mutex<Option<Vec<u8>>>>,
    link_holder: Arc<Mutex<Option<String>>>,
    phase: Arc<Mutex<Option<&'static str>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    verify_cfg: (bool, String, Option<String>, Option<String>, bool),
    last_sync: Arc<std::sync::atomic::AtomicU64>,
    sync_failures: Arc<std::sync::atomic::AtomicU32>,
    events: tokio::sync::broadcast::Sender<Value>,
) -> Result<()> {
    let mut failures = 0u32;
    loop {
        if let Err(e) = ensure_login(&client, &store, &app_qr, &link_holder, &phase).await {
            // Do not give up: a brief outage at start-up (a VPN flap, a DNS hiccup)
            // used to end the task, leaving the API up but nothing ever polled -
            // `login_link` stayed null and only a restart helped.
            failures += 1;
            eprintln!("login failed ({failures}): {e:#} - retrying in 5s");
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        failures = 0;
        let account = match client.require_account() {
            Ok(account) => account,
            Err(_) => {
                // ensure_login came back without an account - its deadline
                // expired, say. Stay in the loop instead of leaving the process
                // with no way to log in.
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = store.save_account(&account) {
            eprintln!("cannot save credentials: {e:#}");
        }
        *state.lock().unwrap() = LocalState::load(&store, &account.own_username);
        if verify_cfg.0 {
            if verify_cfg.4 {
                println!("（会发最多 4 条：文本 + 合成图片 + 现成视频 + 合成语音；--text-only 只发文本）");
            }
            verify(
                &client,
                &state,
                &store,
                &verify_cfg.1,
                verify_cfg.2.as_deref(),
                verify_cfg.3.as_deref().map(std::path::Path::new),
                verify_cfg.4,
            )
            .await;
        } else {
            self_check(&client, &state, &store).await;
        }
        sync_loop(
            client.clone(),
            state.clone(),
            store.clone(),
            shutdown.clone(),
            last_sync.clone(),
            sync_failures.clone(),
            events.clone(),
        )
        .await;

        // The sync loop only returns on shutdown, i.e. on a logout. Start over:
        // the account and the challenge are already gone, so `ensure_login` mints
        // a fresh challenge instead of resuming the dead one.
        println!("已登出，重新开始扫码流程 / logged out, requesting a new challenge");
        shutdown.store(false, std::sync::atomic::Ordering::Relaxed);
        client.forget_account();
        *phase.lock().unwrap() = None;
    }
}

/// Adopt a session that appears in the state dir while we are running.
///
/// Two things write there: our own `secautoauth` renewal, and - when a second
/// copy of this binary shares the directory - the other process completing a
/// login. Without this, whichever process the user happened to scan stays the
/// only one that is logged in, and a restart is the only way to notice.
///
/// Read-only by design: it does not send, so adopting a session that the other
/// process already verified cannot produce a second text.
async fn watch_account(client: Client, store: AccountStore, state: Arc<Mutex<LocalState>>) {
    let mut observed: Option<(u32, Vec<u8>)> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Ok(disk) = store.load_account() else {
            continue;
        };
        let fingerprint = (disk.uin, disk.session_key.clone());
        if observed.as_ref() == Some(&fingerprint) {
            continue;
        }
        observed = Some(fingerprint.clone());
        let current = client.account().map(|a| (a.uin, a.session_key.clone()));
        if current.as_ref() == Some(&fingerprint) {
            continue;
        }
        let fresh = current.is_none();
        let (uin, own) = (disk.uin, disk.own_username.clone());
        if let Err(e) = client.adopt(disk) {
            eprintln!("接管会话失败 / cannot adopt the session: {e:#}");
            continue;
        }
        if fresh {
            println!(
                "接管了别处写入的会话 / adopted a session written elsewhere: uin={uin} 账号={own}（未重复发消息）"
            );
            *state.lock().unwrap() = LocalState::load(&store, &own);
            self_check(&client, &state, &store).await;
        }
    }
}


/// One gentle sync, then a deliberately slow poller: the account is shared with
/// the official client, so we should not hammer the server.
async fn sync_loop(
    client: Client,
    state: Arc<Mutex<LocalState>>,
    store: AccountStore,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    last_sync: Arc<std::sync::atomic::AtomicU64>,
    sync_failures: Arc<std::sync::atomic::AtomicU32>,
    events: tokio::sync::broadcast::Sender<Value>,
) {
    const FAST: u64 = 8;
    /// How long the fast cadence wins after a message arrives.
    const FAST_TAIL: u32 = 8;
    /// The service's own suggestion is only honoured inside this band: below,
    /// polling that rarely would make the chat list stale; above, this process
    /// has no push channel to fall back on.
    const HONOUR: (u64, u64) = (8, 30);

    let mut interval = Duration::from_secs(FAST);
    let mut syncs: u64 = 0;
    let mut first = true;
    let mut fast_left = 0u32;
    let mut hint = 0u32;
    let mut last_heartbeat = std::time::Instant::now();
    loop {
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            println!("sync 已停止（已退出登录）/ sync loop stopped after logout");
            return;
        }
        tokio::time::sleep(interval).await;
        let cursor = state.lock().unwrap().cursor.clone();

        // A heartbeat every five minutes carries the cursor and tells us what
        // the service considers a polite interval.
        if last_heartbeat.elapsed() > Duration::from_secs(300) {
            last_heartbeat = std::time::Instant::now();
            match client.heartbeat(&cursor).await {
                Ok(reply) => {
                    let asked = u64::from(reply.next_interval);
                    if reply.next_interval != hint {
                        hint = reply.next_interval;
                        println!(
                            "心跳: 服务端建议 {}s（采纳区间 {}–{}s，本机无推送通道）",
                            asked, HONOUR.0, HONOUR.1
                        );
                    }
                }
                Err(e) => eprintln!("心跳失败 / heartbeat failed: {e:#}"),
            }
        }

        match client.sync_all(&cursor, 8).await {
            Ok((messages, cursor)) => {
                let count = messages.len();
                let mut guard = state.lock().unwrap();
                let fresh = guard.ingest(&messages);
                guard.cursor = cursor.clone();
                guard.persist_cursor(&store);
                // The body only when it changed, plus a periodic full write so a
                // crash cannot leave the two files far apart.
                if count > 0 || syncs % 60 == 0 {
                    guard.persist(&store);
                }
                drop(guard);
                syncs += 1;
                for stored in fresh {
                    let _ = events.send(json!({
                        "type": "message",
                        "peer": stored.peer,
                        "from": stored.from,
                        "outgoing": stored.outgoing,
                        "message_type": stored.message_type,
                        "text": stored.text,
                        "at": stored.at,
                    }));
                }
                if first || count > 0 {
                    println!("sync: {} new messages", count);
                }
                last_sync.store(wire_time(), std::sync::atomic::Ordering::Relaxed);
                sync_failures.store(0, std::sync::atomic::Ordering::Relaxed);
                first = false;
                if count > 0 {
                    fast_left = FAST_TAIL;
                }
                // Fast right after news, otherwise whatever the service asked
                // for when that is inside the band.
                interval = if fast_left > 0 {
                    fast_left -= 1;
                    Duration::from_secs(FAST)
                } else {
                    Duration::from_secs(u64::from(hint).clamp(HONOUR.0, HONOUR.1))
                };
            }
            Err(e) => {
                let strikes = sync_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                eprintln!("sync: {e:#}（连续第 {strikes} 次失败）");
                interval = Duration::from_secs(20);
            }
        }
    }
}

/// Kept for symmetry with the router; silences an unused-import lint.
#[allow(dead_code)]
fn _unused(_: HashMap<String, String>) {}

#[cfg(test)]
mod appmsg_tests {
    use super::*;

    fn message(xml: &str) -> wxproto::wire::AddMessage {
        wxproto::wire::AddMessage {
            from: "wxid_a".into(),
            to: "wxid_me".into(),
            peer: "wxid_a".into(),
            outgoing: false,
            server_message_id: None,
            message_type: 49,
            content: Vec::new(),
            content_text: Some(xml.to_string()),
            created_at: 0,
            sequence: None,
        }
    }

    #[test]
    fn a_quote_becomes_readable_text() {
        let xml = "<msg><appmsg><title>我也觉得</title><type>57</type><refermsg>\
                   <displayname>高博远</displayname><content>今天下雨了</content>\
                   </refermsg></appmsg></msg>";
        let text = describe(&message(xml));
        assert_eq!(text, "[引用 高博远: 今天下雨了]\n我也觉得");
    }

    #[test]
    fn a_quote_of_a_picture_says_so() {
        let xml = "<msg><appmsg><title>哈哈</title><refermsg>\
                   <displayname>Ada</displayname><content>[图片]</content></refermsg></appmsg></msg>";
        assert!(describe(&message(xml)).contains("Ada"));
        assert!(describe(&message(xml)).contains("[图片]"));
    }

    #[test]
    fn a_plain_link_keeps_its_title() {
        let xml = "<msg><appmsg><title>一篇文章</title><des>副标题</des></appmsg></msg>";
        assert_eq!(describe(&message(xml)), "一篇文章 — 副标题");
    }

    #[test]
    fn unreadable_xml_still_describes_something() {
        assert_eq!(describe(&message("not xml")), "[链接/文件]");
    }
}

#[cfg(test)]
mod resolve_tests {
    use super::*;

    fn local(entries: &[(&str, Option<&str>, Option<&str>)]) -> LocalState {
        LocalState {
            cursor: Vec::new(),
            own_username: "me".into(),
            contacts: entries
                .iter()
                .map(|(username, nickname, remark)| StoredContact {
                    username: (*username).to_string(),
                    nickname: nickname.map(str::to_string),
                    remark: remark.map(str::to_string),
                    is_group: false,
                })
                .collect(),
            chats: Vec::new(),
            messages: Vec::new(),
        }
    }


    fn add_message(peer: &str, from: &str, body: &str, kind: i32, at: u32) -> wxproto::wire::AddMessage {
        wxproto::wire::AddMessage {
            from: from.to_string(),
            to: "me".to_string(),
            peer: peer.to_string(),
            outgoing: from == "me",
            server_message_id: Some(at.to_string()),
            message_type: kind,
            content: body.as_bytes().to_vec(),
            content_text: Some(body.to_string()),
            created_at: at,
            sequence: None,
        }
    }

    fn read_control(peer: &str) -> wxproto::wire::AddMessage {
        add_message(
            peer,
            peer,
            &format!(
                r#"<msg><op id="5"><username>{peer}</username><name>lastMessage</name><arg>{{"messageSvrId":"1","MsgCreateTime":"1"}}</arg></op></msg>"#
            ),
            51,
            1_700_000_500,
        )
    }

    #[test]
    fn mp4_duration_reads_mvhd() {
        let dir = std::env::temp_dir().join("wxapi-mvhd-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clip.mp4");

        // a version-0 mvhd: 4 bytes version+flags, 8 created+modified, then
        // timescale 1000 and duration 4500 -> 4 seconds
        let mut atom = b"mvhd".to_vec();
        atom.extend([0u8, 0, 0, 0]);
        atom.extend([0u8; 8]);
        atom.extend(1000u32.to_be_bytes());
        atom.extend(4500u32.to_be_bytes());
        std::fs::write(&path, &atom).unwrap();
        assert_eq!(mp4_duration_seconds(&path), Some(4));

        // a version-1 mvhd uses 64-bit fields further along
        let mut atom = b"mvhd".to_vec();
        atom.extend([1u8, 0, 0, 0]);
        atom.extend([0u8; 16]);
        atom.extend(600u32.to_be_bytes());
        atom.extend(1800u64.to_be_bytes());
        std::fs::write(&path, &atom).unwrap();
        assert_eq!(mp4_duration_seconds(&path), Some(3));

        // and a file with no mvhd, or a zero timescale, is reported as unknown
        std::fs::write(&path, b"not really an mp4").unwrap();
        assert_eq!(mp4_duration_seconds(&path), None);
        let mut atom = b"mvhd".to_vec();
        atom.extend([0u8; 12]);
        atom.extend(0u32.to_be_bytes());
        atom.extend(100u32.to_be_bytes());
        std::fs::write(&path, &atom).unwrap();
        assert_eq!(mp4_duration_seconds(&path), None);
    }

    #[test]
    fn ingest_counts_unread_and_only_a_read_control_clears_it() {
        let mut state = local(&[("wxid_a", Some("A"), None)]);
        state.ingest(&[
            add_message("wxid_a", "wxid_a", "one", 1, 1_700_000_000),
            add_message("wxid_a", "wxid_a", "two", 1, 1_700_000_001),
        ]);
        assert_eq!(state.chats.len(), 1);
        assert_eq!(state.chats[0].unread, 2);
        assert_eq!(state.chats[0].last_text, "two");
        assert_eq!(state.chats[0].last_at, 1_700_000_001);

        // our own message updates the thread but is not unread
        state.ingest(&[add_message("wxid_a", "me", "mine", 1, 1_700_000_002)]);
        assert_eq!(state.chats[0].unread, 2);

        // a conflicting outgoing flag is recomputed from the sender, not trusted
        let mut mislabelled = add_message("wxid_a", "wxid_a", "three", 1, 1_700_000_003);
        mislabelled.outgoing = true;
        state.ingest(&[mislabelled]);
        assert_eq!(state.chats[0].unread, 3);

        // the counterpart's read control is the only thing that clears it
        state.ingest(&[read_control("wxid_a")]);
        assert_eq!(state.chats.len(), 1, "a control must not create a thread");
        assert_eq!(state.chats[0].unread, 0);

        // a control for a thread that does not exist yet is harmless
        state.ingest(&[read_control("wxid_unknown")]);
        assert_eq!(state.chats.len(), 1);
    }

    #[test]
    fn ingest_marks_groups_and_survives_a_missing_contact() {
        let mut state = local(&[]);
        state.ingest(&[
            add_message("1234@chatroom", "wxid_a", "hi all", 1, 1_700_000_000),
            add_message("wxid_b", "wxid_b", "pic", 3, 1_700_000_001),
        ]);
        assert_eq!(state.chats.len(), 2);
        let group = state
            .chats
            .iter()
            .find(|c| c.peer == "1234@chatroom")
            .expect("group thread");
        assert!(group.is_group);
        // an unknown sender still gets a readable label
        assert_eq!(group.display, "1234@chatroom");
        let image = state.chats.iter().find(|c| c.peer == "wxid_b").unwrap();
        assert_eq!(image.display, "wxid_b", "no contact means fall back to the id");
        assert!(image.last_text.contains("图片") || image.last_text.contains("["));
        assert_eq!(state.chats.iter().map(|c| c.unread).sum::<u32>(), 2);

        // the list is newest first
        assert_eq!(state.chats[0].peer, "wxid_b");
    }

    #[test]
    fn resolve_prefers_exact_then_tolerant() {
        let state = local(&[
            ("wxid_a", Some("张三"), Some("备注A")),
            ("wxid_b", Some("张三 (工作)"), None),
            ("wxid_c", None, Some("  张三 ")),
        ]);
        // an exact username wins outright
        assert_eq!(state.resolve("wxid_a").as_deref(), Some("wxid_a"));
        // a padded or decorated name still resolves, and nothing is lost
        let matches = state.resolve_matches("张三");
        assert!(matches.len() >= 2, "expected several candidates");
        assert!(matches.iter().any(|c| c.username == "wxid_b"));
        // substring on the nickname
        assert_eq!(
            state.resolve_matches("工作").first().map(|c| &c.username),
            Some(&"wxid_b".to_string())
        );
        // no duplicates even though several tiers can hit the same contact
        let names: Vec<&String> = matches.iter().map(|c| &c.username).collect();
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(names.len(), unique.len());
        // and nothing at all
        assert!(state.resolve_matches("不存在的人").is_empty());
        assert!(state.resolve_matches("   ").is_empty());
    }
}
