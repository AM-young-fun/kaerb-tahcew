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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wxproto::client::{Client, LoginStatus};
use wxproto::media::{self, StoredChat, StoredContact, StoredMessage};
use wxproto::{qr, AccountStore};

#[derive(Clone)]
struct App {
    client: Client,
    store: AccountStore,
    state: Arc<Mutex<LocalState>>,
    qr_png: Arc<Mutex<Option<Vec<u8>>>>,
}

#[derive(Default, Clone)]
struct LocalState {
    cursor: Vec<u8>,
    own_username: String,
    contacts: Vec<StoredContact>,
    chats: Vec<StoredChat>,
    messages: Vec<StoredMessage>,
}

impl LocalState {
    fn load(store: &AccountStore, own: &str) -> Self {
        let saved = store.load_or_default(own);
        Self {
            cursor: saved.cursor,
            own_username: own.to_string(),
            contacts: saved.contacts,
            chats: saved.chats,
            messages: saved.messages,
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
    fn ingest(&mut self, messages: &[wxproto::wire::AddMessage]) {
        for message in messages {
            let peer = message.peer.clone();
            let is_group = wxproto::wire::is_group_id(&peer);
            let text = describe(message);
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
                if !message.outgoing {
                    entry.unread = entry.unread.saturating_add(1);
                }
                if message.created_at >= entry.last_at {
                    entry.last_at = message.created_at;
                    entry.last_text = text.clone();
                }
                entry.display = display;
            }
            self.messages.push(StoredMessage {
                peer: peer.clone(),
                from: message.from.clone(),
                outgoing: message.outgoing,
                message_type: message.message_type,
                text,
                at: message.created_at,
            });
        }
        if self.messages.len() > 5000 {
            let drop_count = self.messages.len() - 5000;
            self.messages.drain(..drop_count);
        }
        self.chats.sort_by_key(|c| std::cmp::Reverse(c.last_at));
    }

    fn display_for(&self, peer: &str) -> String {
        self.contacts
            .iter()
            .find(|c| c.username == peer)
            .map(|c| c.display().to_string())
            .unwrap_or_else(|| peer.to_string())
    }

    /// Resolve a user-supplied target: identity, remark, nickname or alias.
    fn resolve(&self, target: &str) -> Option<String> {
        if target.contains('@') && self.contacts.iter().any(|c| c.username == target) {
            return Some(target.to_string());
        }
        if self.contacts.iter().any(|c| c.username == target) {
            return Some(target.to_string());
        }
        self.contacts
            .iter()
            .find(|c| {
                c.remark.as_deref() == Some(target) || c.nickname.as_deref() == Some(target)
            })
            .map(|c| c.username.clone())
    }
}

fn describe(message: &wxproto::wire::AddMessage) -> String {
    match message.message_type {
        1 => message.content_text.clone().unwrap_or_default(),
        3 => "[图片]".into(),
        34 => "[语音]".into(),
        43 => "[视频]".into(),
        47 => "[表情]".into(),
        49 => "[链接/文件]".into(),
        10000 => "[系统消息]".into(),
        other => format!("[type {other}]"),
    }
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

async fn console_login(client: &Client, app_qr: &Arc<Mutex<Option<Vec<u8>>>>) -> Result<()> {
    let computer_name = "wxapi".to_string();
    let mut attempt = client
        .start_qr_login(&computer_name)
        .await
        .context("request a login QR from the WeChat login service")?;

    let link = attempt.login_link();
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
    println!("登录链接 / login link: {link}");
    println!(
        "二维码 PNG 已保存 / QR png written: {}",
        app_qr_dir().join("login-qr.png").display()
    );
    let _ = std::fs::write(app_qr_dir().join("login-qr.png"), &attempt.qr_png);
    *app_qr.lock().unwrap() = Some(attempt.qr_png.clone());

    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        if std::time::Instant::now() > deadline {
            anyhow::bail!("login timed out after 10 minutes");
        }
        match client.poll_login(&mut attempt).await {
            Ok(LoginStatus::Approved) => break,
            Ok(LoginStatus::Rejected | LoginStatus::Expired) => {
                println!("二维码失效，重新获取 / QR expired, requesting a new one");
                attempt = client.start_qr_login(&computer_name).await?;
                *app_qr.lock().unwrap() = Some(attempt.qr_png.clone());
            }
            Ok(LoginStatus::Scanned) => {
                std::thread::sleep(Duration::from_millis(1500));
            }
            Ok(LoginStatus::Pending) => {
                std::thread::sleep(Duration::from_millis(2000));
            }
            Err(e) => {
                eprintln!("poll: {e}");
                std::thread::sleep(Duration::from_millis(2500));
            }
        }
    }
    println!("已扫码，正在换取登录凭证 / approved, exchanging credentials");
    let account = client.complete_login(&mut attempt).await?;
    println!("登录成功: uin={} 账号={}", account.uin, account.own_username);
    Ok(())
}

fn app_qr_dir() -> PathBuf {
    let dir = PathBuf::from(".wxapi");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

async fn status(State(app): State<App>) -> Json<Value> {
    let account = app.client.account();
    let state = app.state.lock().unwrap().clone();
    Json(json!({
        "logged_in": account.is_some(),
        "uin": account.as_ref().map(|a| a.uin),
        "own_username": account.as_ref().map(|a| a.own_username.clone()),
        "contacts": state.contacts.len(),
        "chats": state.chats.len(),
        "sync_cursor_bytes": state.cursor.len(),
    }))
}

async fn qr_png(State(app): State<App>) -> Result<Vec<u8>, (StatusCode, String)> {
    app.qr_png
        .lock()
        .unwrap()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "no QR issued".into()))
}

#[derive(Deserialize)]
struct RefreshQuery {
    #[serde(default)]
    refresh: bool,
}

async fn contacts(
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

async fn refresh_contacts(app: &App) -> Result<(), (StatusCode, String)> {
    let identities = app
        .client
        .contact_identities(64)
        .await
        .map_err(err)?;
    let mut contacts = Vec::new();
    for chunk in identities.chunks(2) {
        let users = chunk.to_vec();
        match app.client.lookup_contacts(&users).await {
            Ok(records) => {
                for record in records {
                    contacts.push(StoredContact {
                        username: record.username,
                        nickname: record.nickname,
                        remark: record.remark,
                        is_group: record.is_group,
                    });
                }
            }
            Err(e) => eprintln!("lookup {users:?}: {e}"),
        }
    }
    let mut state = app.state.lock().unwrap();
    state.contacts = contacts;
    state.persist(&app.store);
    Ok(())
}

async fn chats(State(app): State<App>) -> Json<Value> {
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
async fn sync(State(app): State<App>) -> Result<Json<Value>, (StatusCode, String)> {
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
struct TextBody {
    to: String,
    text: String,
}

async fn send_text(
    State(app): State<App>,
    Json(body): Json<TextBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let receipt = app.client.send_text(&to, &body.text).await.map_err(err)?;
    Ok(Json(json!({ "to": to, "receipt": receipt })))
}

#[derive(Deserialize)]
struct MediaBody {
    to: String,
    path: String,
    #[serde(default)]
    seconds: Option<u32>,
    #[serde(default)]
    duration_ms: Option<u32>,
}

async fn send_image(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let outcome = media::send_image(&app.client, &to, PathBuf::from(&body.path).as_path())
        .await
        .map_err(err)?;
    Ok(Json(json!({ "to": to, "result": outcome })))
}

async fn send_video(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let seconds = body.seconds.unwrap_or(3);
    let outcome = media::send_video(
        &app.client,
        &to,
        PathBuf::from(&body.path).as_path(),
        seconds,
    )
    .await
    .map_err(err)?;
    Ok(Json(json!({ "to": to, "result": outcome })))
}

async fn send_voice(
    State(app): State<App>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let to = resolve(&app, &body.to)?;
    let duration = body.duration_ms.unwrap_or(3000);
    let outcome = media::send_voice(
        &app.client,
        &to,
        PathBuf::from(&body.path).as_path(),
        duration,
    )
    .await
    .map_err(err)?;
    Ok(Json(json!({ "to": to, "result": outcome })))
}

fn resolve(app: &App, target: &str) -> Result<String, (StatusCode, String)> {
    let state = app.state.lock().unwrap();
    state.resolve(target).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("no contact matches {target:?}; call GET /api/contacts?refresh=1 first"),
        )
    })
}

fn err<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, e.to_string())
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Cli {
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    port: Option<u16>,
}

fn parse_cli() -> (PathBuf, u16) {
    let mut state_dir = PathBuf::from("state");
    let mut port = 8765u16;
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
            "--help" | "-h" => {
                println!("wxapi [--state-dir DIR] [--port PORT]");
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument {other}");
                i += 1;
            }
        }
    }
    (state_dir, port)
}

#[tokio::main]
async fn main() -> Result<()> {
    let (state_dir, port) = parse_cli();
    let store = AccountStore::new(&state_dir);
    let timeout = Duration::from_secs(30);

    let client = match store.load_account() {
        Ok(account) => {
            println!(
                "reusing saved account {} (delete {} to log in again)",
                account.own_username,
                store.account_path().display()
            );
            Client::with_account(account, timeout)?
        }
        Err(_) => {
            let client = Client::new(timeout);
            let qr_holder = Arc::new(Mutex::new(None));
            console_login(&client, &qr_holder).await?;
            let account = client.require_account()?;
            store.save_account(&account)?;
            println!("凭证已保存 / credentials saved: {}", store.account_path().display());
            client
        }
    };

    let own = client.require_account()?.own_username.clone();
    let state = Arc::new(Mutex::new(LocalState::load(&store, &own)));
    let app = App {
        client: client.clone(),
        store: store.clone(),
        state: state.clone(),
        qr_png: Arc::new(Mutex::new(None)),
    };

    // One gentle sync so the API has something to show, then a slow poller.
    match client.sync_all(&state.lock().unwrap().cursor.clone(), 8).await {
        Ok((messages, cursor)) => {
            let mut guard = state.lock().unwrap();
            guard.ingest(&messages);
            guard.cursor = cursor;
            guard.persist(&store);
            println!("initial sync: {} messages", messages.len());
        }
        Err(e) => eprintln!("initial sync failed (will retry in background): {e}"),
    }

    let poller = {
        let client = client.clone();
        let state = state.clone();
        let store = store.clone();
        tokio::spawn(async move {
            // Deliberately slow: the account is shared with a real client.
            let mut interval = Duration::from_secs(10);
            loop {
                tokio::time::sleep(interval).await;
                let cursor = state.lock().unwrap().cursor.clone();
                match client.sync_all(&cursor, 8).await {
                    Ok((messages, cursor)) => {
                        let mut guard = state.lock().unwrap();
                        guard.ingest(&messages);
                        guard.cursor = cursor;
                        guard.persist(&store);
                        if !messages.is_empty() {
                            println!("sync: {} new messages", messages.len());
                        }
                        interval = Duration::from_secs(10);
                    }
                    Err(e) => {
                        eprintln!("sync: {e}");
                        interval = Duration::from_secs(20);
                    }
                }
            }
        })
    };

    let router = Router::new()
        .route("/", get(|| async { "wxapi: WeChat native protocol HTTP API\n" }))
        .route("/api/status", get(status))
        .route("/api/qr", get(qr_png))
        .route("/api/contacts", get(contacts))
        .route("/api/chats", get(chats))
        .route("/api/sync", post(sync))
        .route("/api/send/text", post(send_text))
        .route("/api/send/image", post(send_image))
        .route("/api/send/video", post(send_video))
        .route("/api/send/voice", post(send_voice))
        .with_state(app);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("HTTP API: http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let serve = axum::serve(listener, router);
    tokio::select! {
        result = serve => result?,
        _ = poller => {}
    }
    Ok(())
}

/// Silence unused warnings for helpers kept for the media endpoints.
#[allow(dead_code)]
fn _unused(_: HashMap<String, String>, _: Cli) {}
