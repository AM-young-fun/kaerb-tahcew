//! `wxapid` - the multi-tenant HTTP service.
//!
//! One process, many bound accounts. Every `/v1` call needs the API key from
//! `WXAPI_API_KEY`; the only public routes are `/healthz` and a session's
//! `qr.png` (a login prompt has to be embeddable in a page).
//!
//! ```text
//! POST /v1/sessions                     -> {session_id, login_link, qr_url}
//! GET  /v1/sessions/{id}                -> {status}
//! GET  /v1/sessions/{id}/qr.png         -> image/png
//! GET  /v1/sessions/{id}/events         -> text/event-stream
//! GET  /v1/sessions/{id}/chats|contacts|messages
//! POST /v1/sessions/{id}/send/text|image|video|voice|file
//! POST /v1/sessions/{id}/sync
//! DELETE /v1/sessions/{id}
//! ```

use axum::{
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::path::PathBuf;
use base64::Engine as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as _;
use wxapi::db::Db;
use wxapi::tenant::{mochi_sign, now_millis, MediaKind, Mochi, Service, Webhook};

#[derive(Clone)]
struct Ctx {
    service: Service,
    api_key: String,
    public_base: String,
    mochi: Option<Mochi>,
    /// What the last Mochi -> WeChat send did, shown by `GET /v1/mochi`.
    mochi_sent: std::sync::Arc<std::sync::Mutex<Option<Value>>>,
    /// Newest first: a reply posts the image, then the text, so one slot hid
    /// the image result behind the text.
    mochi_sends: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Value>>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wxapi::init_client_version_from_env()?;
    wxapi::init_proxy_from_env()?;
    let api_key = std::env::var("WXAPI_API_KEY").unwrap_or_default();
    let bind = std::env::var("WXAPI_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    // Railway (and most PaaS) inject PORT and expect the app to use it.
    let port: u16 = std::env::var("WXAPI_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let db_path = PathBuf::from(
        std::env::var("WXAPI_DB").unwrap_or_else(|_| "data/wxapi.db".into()),
    );
    let incoming = std::env::var("WXAPI_INCOMING")
        .map(PathBuf::from)
        .unwrap_or_else(|_| db_path.parent().unwrap_or(std::path::Path::new(".")).join("incoming"));
    // No "wxapi-service-abcdef" on the login card: a plain desktop name, or
    // whatever WXAPI_DEVICE_NAME says.
    let device_name = std::env::var("WXAPI_DEVICE_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(wxapi::random_device_name);
    let device_type = std::env::var("WXAPI_DEVICE_TYPE").ok().filter(|v| !v.is_empty());
    let public_base = std::env::var("WXAPI_PUBLIC_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            // Railway hands the public hostname to the container; deriving the
            // base from it means the QR URL works without extra configuration.
            std::env::var("RAILWAY_PUBLIC_DOMAIN")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|domain| format!("https://{}", domain.trim().trim_end_matches('/')))
        })
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    let max_sessions: usize = std::env::var("WXAPI_MAX_SESSIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);
    let mochi = std::env::var("WXAPI_MOCHI_SECRET")
        .ok()
        .filter(|v| v.len() >= 16)
        .map(|secret| Mochi {
            secret,
            // Optional: pin a session, otherwise the newest bound account is
            // used - scanning on / is enough, nothing else to configure.
            session: std::env::var("WXAPI_MOCHI_SESSION")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            callback: std::env::var("WXAPI_MOCHI_CALLBACK")
                .ok()
                .filter(|v| !v.is_empty()),
            name: std::env::var("WXAPI_MOCHI_NAME").unwrap_or_else(|_| "WeChat".into()),
        });

    let webhook = std::env::var("WXAPI_WEBHOOK_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|url| Webhook {
            url,
            secret: std::env::var("WXAPI_WEBHOOK_SECRET")
                .ok()
                .filter(|value| !value.trim().is_empty()),
        });

    let loopback = bind == "127.0.0.1" || bind == "::1" || bind == "localhost";
    if api_key.trim().is_empty() {
        if loopback {
            eprintln!("warn: WXAPI_API_KEY is empty; only the loopback interface is exposed");
        } else {
            anyhow::bail!(
                "refusing to listen on {bind} without WXAPI_API_KEY - set a key, or bind 127.0.0.1"
            );
        }
    }

    let db = Db::open(&db_path)?;
    let service = Service::new(
        db,
        incoming,
        device_name,
        device_type,
        if public_base.is_empty() {
            None
        } else {
            Some(public_base.clone())
        },
        max_sessions,
        webhook.clone(),
        mochi.clone(),
    );
    if let Some(hook) = &webhook {
        println!("webhook: {}", hook.url);
    }
    let resumed = service.resume()?;
    match service.resume_logins() {
        Ok(0) => {}
        Ok(n) => println!("resumed {n} login(s) that were waiting for a scan"),
        Err(e) => eprintln!("cannot resume pending logins: {e:#}"),
    }
    if resumed > 0 {
        println!("resumed {resumed} bound session(s) from {}", db_path.display());
    }

    if mochi.is_none() && std::env::var("WXAPI_MOCHI_SECRET").is_ok() {
        eprintln!(
            "warn: WXAPI_MOCHI_SECRET is set but shorter than 16 characters; \
             the mochi bridge stays off and /mochi/* answers 503"
        );
    }
    if let Some(mochi) = &mochi {
        println!(
            "mochi bridge enabled: session {} (callback: {})",
            mochi
                .session
                .as_deref()
                .map(|s| &s[..8.min(s.len())])
                .unwrap_or("newest bound"),
            mochi.callback.as_deref().unwrap_or("none")
        );
    }
    let ctx = Ctx {
        service,
        api_key,
        public_base,
        mochi,
        mochi_sent: std::sync::Arc::new(std::sync::Mutex::new(None)),
        mochi_sends: std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
    };
    let app = router(ctx);
    let addr = format!("{bind}:{port}");
    // One line an operator can grep for, with everything needed to tell a healthy start
    // from a misconfigured one. Railway shows stdout as-is, so this is the first thing
    // in the deploy log.
    println!(
        "wxapid starting: version={} bind={addr} db={} key={} incoming={}",
        version_label(),
        db_path.display(),
        if std::env::var("WXAPI_API_KEY").map(|k| !k.is_empty()).unwrap_or(false) {
            "set"
        } else {
            "unset"
        },
        std::env::var("WXAPI_INCOMING").unwrap_or_else(|_| "(default)".into()),
    );
    println!("wxapid listening on http://{addr} (db: {})", db_path.display());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn router(ctx: Ctx) -> Router {
    let guarded = Router::new()
        .route("/v1/sessions", get(list_sessions).post(create_session))
        .route("/v1/sessions/import", post(import_session))
        .route("/v1/sessions/{id}", get(session_status).delete(logout))
        .route("/v1/sessions/{id}/events", get(events))
        .route("/v1/sessions/{id}/chats", get(chats))
        .route("/v1/sessions/{id}/contacts", get(contacts))
            .route("/v1/sessions/{id}/groups", get(groups))
            .route("/v1/sessions/{id}/room", get(room))
        .route("/v1/sessions/{id}/messages", get(messages))
        .route("/v1/sessions/{id}/sync", post(sync_now))
        .route("/v1/sessions/{id}/renew", post(renew_session))
        // The media descriptor format is the one thing that cannot be guessed;
        // this shows exactly what WeChat sent.
        .route("/v1/debug/last-media", get(debug_last_media))
        .route("/v1/debug/fetch-media", get(debug_fetch_media))
        .route("/v1/debug/egress", get(debug_egress))
        .route("/v1/mochi", get(mochi_diag))
        .route("/v1/proxy", get(proxy_diag))
        .route("/v1/sessions/{id}/send/text", post(send_text))
        .route("/v1/sessions/{id}/send/image", post(send_image))
        .route("/v1/sessions/{id}/send/video", post(send_video))
        .route("/v1/sessions/{id}/send/voice", post(send_voice))
            .route("/v1/sessions/{id}/send/file", post(send_file))
        .route("/v1/sessions/{id}/probe/image", post(probe_image))
        .route_layer(middleware::from_fn_with_state(ctx.clone(), require_key));

    // No key: a webpage has to be able to point an <img> at the QR, and the
    // session id is 128 random bits.
    let public = Router::new()
        .route("/", get(landing))
        .route("/public/session", post(public_create))
        .route("/public/session/{id}", get(public_status))
        .route("/healthz", get(healthz))
        .route("/v1/sessions/{id}/qr.png", get(qr_png))
        .route("/mochi/login", post(mochi_login))
        .route("/mochi/send", post(mochi_send))
        .route("/mochi/send-image", post(mochi_send_image))
        .route("/mochi/ping", post(mochi_ping));

    public.merge(guarded).with_state(ctx)
}

async fn require_key(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let header_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let provided = bearer.or(header_key).unwrap_or("");
    if !ctx.api_key.is_empty() && constant_time_eq(provided, &ctx.api_key) {
        return Ok(next.run(request).await);
    }
    if ctx.api_key.is_empty() {
        // Loopback-only deployments may run without a key; everything else was
        // refused at startup.
        return Ok(next.run(request).await);
    }
    Err(StatusCode::UNAUTHORIZED)
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

#[derive(Debug)]
#[derive(Deserialize)]
struct PeerQuery {
    peer: String,
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        let text = format!("{error:#}");
        let status = if text.contains("not bound yet") {
            StatusCode::CONFLICT
        } else if text.contains("no contact matches") || text.contains("not found") {
            StatusCode::NOT_FOUND
        } else if text.starts_with("give either") || text.contains("bad request") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::BAD_GATEWAY
        };
        ApiError(status, text)
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true, "service": "wxapid", "version": version_label() }))
}

async fn create_session(State(ctx): State<Ctx>) -> Result<Json<Value>, ApiError> {
    let (id, login_link) = ctx.service.create().await?;
    let qr_path = format!("/v1/sessions/{id}/qr.png");
    let qr_url = if ctx.public_base.is_empty() {
        qr_path.clone()
    } else {
        format!("{}{}", ctx.public_base, qr_path)
    };
    Ok(Json(json!({
        "session_id": id,
        "status": "pending",
        "login_link": login_link,
        "qr_path": qr_path,
        "qr_url": qr_url,
        "expires_in": 15 * 60,
    })))
}

async fn list_sessions(State(ctx): State<Ctx>) -> Result<Json<Value>, ApiError> {
    let rows = ctx.service.db().list_sessions()?;
    let sessions: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "session_id": row.id,
                "status": row.status,
                "own_username": row.own_username,
                "uin": row.uin,
                "created_at": row.created_at,
            })
        })
        .collect();
    Ok(Json(json!({ "sessions": sessions })))
}

async fn session_status(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = ctx
        .service
        .db()
        .session(&id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("unknown session {id}")))?;
    let qr_path = format!("/v1/sessions/{id}/qr.png");
    let qr_url = if ctx.public_base.is_empty() {
        qr_path
    } else {
        format!("{}{}", ctx.public_base, qr_path)
    };
    // What this session announces to WeChat, readable before scanning.
    let profile = ctx
        .service
        .db()
        .attempt_json(&row.id)
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<wxproto::client::PendingQr>(&json).ok())
        .map(|pending| {
            json!({
                "device_type": pending.device.device_type,
                "client_version": pending.device.client_version,
            })
        });
    Ok(Json(json!({
        "session_id": row.id,
        "status": row.status,
        "bound": row.status == "bound",
        "login_link": row.login_link,
        "qr_url": qr_url,
        "own_username": row.own_username,
        "uin": row.uin,
        "created_at": row.created_at,
        "device_name": row.device_name,
        "profile": profile,
        "last_error": ctx.service.db().last_error(&row.id).ok().flatten(),
    })))
}

async fn qr_png(State(ctx): State<Ctx>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let png = ctx
        .service
        .db()
        .qr_png(&id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no QR issued for this session".into()))?;
    let mut response = png.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("image/png"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

async fn logout(State(ctx): State<Ctx>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    ctx.service.logout(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    peer: Option<String>,
    #[serde(default)]
    refresh: Option<bool>,
}

async fn chats(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let chats = ctx.service.db().chats(&id, query.limit.unwrap_or(50))?;
    Ok(Json(json!({ "chats": chats })))
}

/// Groups the account is in.
///
/// The address book is the first source, but a room the account is actually chatting
/// in is not guaranteed to be there - on the live account `contactsync` is rejected and
/// the fallback returns four contacts, none of them a room. So the chat list is folded
/// in as well, which is what makes `/groups` non-empty for such an account.
async fn groups(State(ctx): State<Ctx>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let db = ctx.service.db();
    // An unknown session is a 404 here like everywhere else, rather than an empty list
    // that reads as "an account with no groups".
    if db.session(&id)?.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("no session {id}")));
    }
    let mut out: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for contact in db.contacts(&id)? {
        if contact.is_group && seen.insert(contact.username.clone()) {
            out.push(json!({ "peer": contact.username, "display": contact.display() }));
        }
    }
    for chat in db.chats(&id, 500)? {
        if chat.is_group && seen.insert(chat.peer.clone()) {
            out.push(json!({ "peer": chat.peer, "display": chat.display }));
        }
    }
    Ok(Json(json!({ "groups": out })))
}

/// One room's roster, with the nicknames the server sends for each member.
async fn room(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Query(query): Query<PeerQuery>,
) -> Result<Json<Value>, ApiError> {
    let account = ctx.service.ensure_loaded(&id)?;
    let peer = ctx.service.resolve(&id, &query.peer)?;
    let roster = account.client.room_members(&peer, 0).await?;
    let members: Vec<Value> = roster
        .members
        .iter()
        .zip(roster.display_names.iter())
        .map(|(username, display)| json!({ "username": username, "display": display }))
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

async fn contacts(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if query.refresh.unwrap_or(false) {
        ctx.service.refresh_contacts(&id).await?;
    }
    let contacts = ctx.service.db().contacts(&id)?;
    Ok(Json(json!({ "contacts": contacts })))
}

async fn messages(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let messages = ctx
        .service
        .db()
        .messages(&id, query.peer.as_deref(), query.limit.unwrap_or(50))?;
    Ok(Json(json!({ "peer": query.peer, "messages": messages })))
}

async fn events(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let account = ctx.service.ensure_loaded(&id)?;
    let ready = tokio_stream::once(Ok(Event::default()
        .event("ready")
        .data(json!({ "session_id": id, "ok": true }).to_string())));
    let live = BroadcastStream::new(account.events.subscribe()).map(|item| {
        let payload = match item {
            Ok(value) => value.to_string(),
            Err(_) => json!({ "type": "lagged" }).to_string(),
        };
        Ok(Event::default().event("message").data(payload))
    });
    Ok(Sse::new(ready.chain(live)).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
struct TextBody {
    to: String,
    text: String,
}

async fn send_text(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<TextBody>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        ctx.service.send_text(&id, &body.to, &body.text).await?,
    ))
}

#[derive(Deserialize)]
struct MediaBody {
    to: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    seconds: Option<u32>,
    #[serde(default)]
    duration_ms: Option<u32>,
    #[serde(default)]
    keep: bool,
}

async fn send_image(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, ApiError> {
    let value = ctx
        .service
        .send_media(
            &id,
            &body.to,
            body.url.as_deref(),
            body.path.as_deref(),
            MediaKind::Image,
            0,
            0,
            body.keep,
        )
        .await?;
    Ok(Json(value))
}

async fn send_video(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, ApiError> {
    let value = ctx
        .service
        .send_media(
            &id,
            &body.to,
            body.url.as_deref(),
            body.path.as_deref(),
            MediaKind::Video,
            body.seconds.unwrap_or(3),
            0,
            body.keep,
        )
        .await?;
    Ok(Json(value))
}

async fn send_file(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, ApiError> {
    let value = ctx
        .service
        .send_media(
            &id,
            &body.to,
            body.url.as_deref(),
            body.path.as_deref(),
            MediaKind::File,
            0,
            0,
            body.keep,
        )
        .await?;
    Ok(Json(value))
}

async fn send_voice(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<MediaBody>,
) -> Result<Json<Value>, ApiError> {
    let value = ctx
        .service
        .send_media(
            &id,
            &body.to,
            body.url.as_deref(),
            body.path.as_deref(),
            MediaKind::Voice,
            0,
            body.duration_ms.unwrap_or(3000),
            body.keep,
        )
        .await?;
    Ok(Json(value))
}

#[derive(Deserialize)]
struct ProbeBody {
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

async fn probe_image(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    Json(body): Json<ProbeBody>,
) -> Result<Json<Value>, ApiError> {
    let to = match body.to {
        Some(to) => ctx.service.resolve(&id, &to)?,
        None => ctx
            .service
            .db()
            .session(&id)?
            .and_then(|row| row.own_username)
            .ok_or_else(|| ApiError(StatusCode::CONFLICT, "session is not bound".into()))?,
    };
    let value = ctx
        .service
        .probe_image(&id, &to, body.url.as_deref(), body.path.as_deref())
        .await?;
    Ok(Json(value))
}

async fn sync_now(State(ctx): State<Ctx>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let count = ctx.service.sync_now(&id).await?;
    Ok(Json(json!({ "new_messages": count })))
}

// ---------------------------------------------------------------------------
// Mochi custom channel bridge (docs/MOCHI.md)
// ---------------------------------------------------------------------------

/// Check `X-Mochi-Timestamp` / `X-Mochi-Signature` against the configured
/// secret. Mochi signs `<timestamp>.<raw body>`; the raw bytes matter, so the
/// handlers take `Bytes`, never `Json`.
fn mochi_check(ctx: &Ctx, headers: &HeaderMap, body: &[u8]) -> Result<(), ApiError> {
    let Some(mochi) = ctx.mochi.as_ref() else {
        // Distinct from 404 on purpose: 404 means "this build has no /mochi
        // routes", 503 means "the routes are here but the bridge is off".
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "mochi bridge is not configured: set WXAPI_MOCHI_SECRET (16+ chars)".into(),
        ));
    };
    let timestamp = headers
        .get("x-mochi-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing x-mochi-timestamp".into()))?;
    let signature = headers
        .get("x-mochi-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "missing x-mochi-signature".into()))?;
    let sent: i64 = timestamp
        .parse()
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "bad x-mochi-timestamp".into()))?;
    let now_ms: i64 = now_millis().parse().unwrap_or(0);
    if (now_ms - sent).abs() > 5 * 60 * 1000 {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "timestamp is more than 5 minutes off".into(),
        ));
    }
    let raw = std::str::from_utf8(body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "body is not UTF-8".into()))?;
    let expected = mochi_sign(&mochi.secret, timestamp, raw);
    if !constant_time_eq(signature, &expected) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "signature mismatch".into(),
        ));
    }
    Ok(())
}

async fn mochi_login(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    mochi_check(&ctx, &headers, &body)?;
    let name = ctx
        .mochi
        .as_ref()
        .map(|m| m.name.clone())
        .unwrap_or_else(|| "WeChat".into());
    Ok(Json(json!({
        "ok": true,
        "account": { "id": "wechat", "name": name },
    })))
}

async fn mochi_ping(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    mochi_check(&ctx, &headers, &body)?;
    Ok(Json(json!({ "ok": true, "version": 1, "bot": "mochi" })))
}

#[derive(Deserialize)]
struct MochiChatId {
    id: String,
}

#[derive(Deserialize)]
struct MochiSendBody {
    chat: MochiChatId,
    #[serde(default)]
    text: String,
}

async fn mochi_send(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    mochi_check(&ctx, &headers, &body)?;
    let parsed: MochiSendBody = serde_json::from_slice(&body)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("bad body: {e}")))?;
    let session = mochi_session(&ctx)?;
    if parsed.text.trim().is_empty() {
        // Nothing to send is a success for Mochi (a silent bot), not an error.
        return Ok(Json(json!({ "ok": true, "skipped": "empty text" })));
    }
    // Acknowledge at once; a WeChat send through a residential gateway can take
    // minutes and Mochi's HTTP client gives up long before that.
    {
        let ctx = ctx.clone();
        let to = parsed.chat.id.clone();
        let text = parsed.text.clone();
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let outcome = ctx.service.send_text(&session, &to, &text).await;
            let elapsed = started.elapsed().as_millis() as u64;
            if let Err(e) = &outcome {
                eprintln!("mochi text send failed: {e:#}");
            }
            record_send_ms(&ctx, "text", &to, &outcome, elapsed);
        });
    }
    Ok(Json(json!({ "ok": true, "queued": true })))
}

#[derive(Deserialize)]
struct MochiImage {
    #[serde(default)]
    data: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default, rename = "mimeType")]
    mime_type: String,
}

#[derive(Deserialize)]
struct MochiImageBody {
    chat: MochiChatId,
    image: MochiImage,
}

async fn mochi_send_image(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    mochi_check(&ctx, &headers, &body)?;
    let parsed: MochiImageBody = serde_json::from_slice(&body)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("bad body: {e}")))?;
    let session = mochi_session(&ctx)?;

    let (path, temporary) = if let Some(url) = parsed
        .image
        .url
        .as_deref()
        .filter(|u| u.starts_with("http"))
    {
        (url.to_string(), None)
    } else {
        if parsed.image.data.is_empty() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "image.data is empty".into()));
        }
        let bytes = BASE64
            .decode(parsed.image.data.as_bytes())
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("bad base64: {e}")))?;
        let ext = match parsed.image.mime_type.as_str() {
            "image/png" => "png",
            "image/gif" => "gif",
            "image/webp" => "webp",
            _ => "jpg",
        };
        let dir = std::env::var("WXAPI_INCOMING")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("incoming"));
        std::fs::create_dir_all(&dir)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
        let path = dir.join(format!("mochi-{}.{ext}", now_millis()));
        std::fs::write(&path, &bytes)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
        (path.display().to_string(), Some(path))
    };

    {
        let ctx = ctx.clone();
        let to = parsed.chat.id.clone();
        let url = if temporary.is_none() { Some(path.clone()) } else { None };
        let file = if temporary.is_some() { Some(path.clone()) } else { None };
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let outcome = ctx
                .service
                .send_media(&session, &to, url.as_deref(), file.as_deref(), MediaKind::Image, 0, 0, false)
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            if let Err(e) = &outcome {
                eprintln!("mochi image send failed: {e:#}");
            }
            if let Some(file) = &temporary {
                let _ = std::fs::remove_file(file);
            }
            record_send_ms(&ctx, "image", &to, &outcome, elapsed);
        });
    }
    Ok(Json(json!({ "ok": true, "queued": true })))
}

fn record_send<E: std::fmt::Display>(
    ctx: &Ctx,
    kind: &str,
    to: &str,
    outcome: &Result<Value, E>,
) {
    record_send_ms(ctx, kind, to, outcome, 0);
}

fn record_send_ms<E: std::fmt::Display>(
    ctx: &Ctx,
    kind: &str,
    to: &str,
    outcome: &Result<Value, E>,
    elapsed_ms: u64,
) {
    let value = match outcome {
        Ok(_) => json!({ "kind": kind, "to": to, "ok": true, "at": now_millis(), "ms": elapsed_ms }),
        Err(e) => json!({ "kind": kind, "to": to, "ok": false, "error": e.to_string(), "at": now_millis(), "ms": elapsed_ms }),
    };
    eprintln!("mochi <- {value}");
    *ctx.mochi_sent.lock().unwrap() = Some(value.clone());
    let mut recent = ctx.mochi_sends.lock().unwrap();
    recent.push_front(value);
    while recent.len() > 20 {
        recent.pop_back();
    }
}

fn mochi_session(ctx: &Ctx) -> Result<String, ApiError> {
    ctx.service
        .mochi_session_id()
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?
        .ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "no bound session yet: open / and scan the QR first".into(),
            )
        })
}

// ---------------------------------------------------------------------------
// Public onboarding: open the root page, scan once, the session is stored.
// ---------------------------------------------------------------------------

const LANDING: &str = r##"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>绑定微信</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#0f1115; color:#e6e8ee; font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; padding:24px; box-sizing:border-box; }
  .wrap { width:min(460px,94vw); }
  .card { position:relative; background:#171a21; border:1px solid #262b36; border-radius:16px; padding:28px; }
  .ver { position:absolute; top:12px; right:14px; font-size:12px; color:#6b7385; letter-spacing:.03em; }
  h1 { margin:0 0 6px; font-size:20px; }
  h2 { margin:22px 0 8px; font-size:14px; color:#9aa3b2; font-weight:500; }
  p  { margin:0 0 18px; color:#9aa3b2; font-size:14px; }
  button { width:100%; padding:12px 16px; border:0; border-radius:10px; background:#6d5dfc; color:#fff;
           font-size:15px; font-weight:600; cursor:pointer; }
  button.secondary { background:#262b36; font-weight:500; }}
  button:disabled { opacity:.5; cursor:default; }
  #qr { display:none; }
  #qr img { width:100%; border-radius:12px; background:#fff; padding:12px; box-sizing:border-box; }
  .row { display:flex; gap:10px; margin-top:14px; }
  .badge { display:inline-block; padding:3px 10px; border-radius:999px; font-size:12px; background:#262b36; color:#9aa3b2; }
  .badge.ok { background:#12351f; color:#5ddc9a; }
  .badge.warn { background:#3a2a12; color:#f0b95c; }
  code { display:block; word-break:break-all; background:#0f1115; border:1px solid #262b36; border-radius:8px;
         padding:10px; font-size:13px; color:#9fd0ff; margin-top:8px; }
  .list { margin-top:10px; display:flex; flex-direction:column; gap:8px; }
  .item { display:flex; align-items:center; gap:10px; background:#171a21; border:1px solid #262b36;
          border-radius:10px; padding:10px 12px; font-size:13px; }}
  .item .id { flex:1; font-family:ui-monospace,monospace; color:#9fd0ff; word-break:break-all; }}
  .item button { width:auto; padding:6px 10px; font-size:12px; background:#262b36; }}
  .muted { color:#6b7385; font-size:12px; }}
</style></head><body>
<div class="wrap">
  <div class="card">
    <span class="ver">__VERSION__</span>
    <h1>绑定微信</h1>
    <p>用微信扫下面的二维码，手机上点确认。绑定信息保存在服务端数据库里，只需扫一次。</p>
    <button id="start">开始绑定</button>
    <div id="qr">
      <img id="qrimg" alt="二维码">
      <div class="row"><span class="badge" id="state">等待扫码</span></div>
      <p id="hint" style="margin-top:14px">二维码几分钟就过期，过期后点下面重新生成。</p>
      <button id="again" class="secondary">重新生成二维码</button>
    </div>
  </div>

  <h2>这台浏览器创建的会话</h2>
  <div class="list" id="list"><div class="muted">还没有。</div></div>
  <div class="muted" style="margin-top:8px">列表只存在本机浏览器里；会话 id 本身就是凭证，别外传。</div>
</div>

<script>
const KEY = 'wxapi.sessions';
let sid = null, timer = null;
const $ = (id) => document.getElementById(id);
const store = {
  all() { try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch (e) { return []; } },
  save(list) { localStorage.setItem(KEY, JSON.stringify(list.slice(0, 20))); },
  add(id) { const list = this.all().filter(x => x.id !== id); list.unshift({ id, at: Date.now() }); this.save(list); },
};
function setState(text, cls) { const el = $('state'); el.textContent = text; el.className = 'badge ' + (cls || ''); }

function badge(status) {
  const cls = status === 'bound' ? 'ok' : (status === 'pending' || status === 'scanned') ? 'warn' : '';
  return '<span class="badge ' + cls + '">' + status + '</span>';
}

async function renderList() {
  const list = store.all();
  if (!list.length) { $('list').innerHTML = '<div class="muted">还没有。</div>'; return; }
  const rows = await Promise.all(list.map(async (entry) => {
    try {
      const r = await fetch('/public/session/' + entry.id);
      if (!r.ok) return { id: entry.id, status: 'unknown', own: null };
      const d = await r.json();
      return { id: entry.id, status: d.status, own: d.own_username };
    } catch (e) { return { id: entry.id, status: 'offline', own: null }; }
  }));
  $('list').innerHTML = rows.map((row) =>
    '<div class="item">' + badge(row.status) +
    '<span class="id">' + row.id + (row.own ? '<br><span class="muted">' + row.own + '</span>' : '') + '</span>' +
    '<button data-copy="' + row.id + '">复制</button></div>').join('');
  document.querySelectorAll('[data-copy]').forEach((b) => {
    b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = '已复制'; }
      catch (e) { prompt('复制这个会话 id', b.dataset.copy); }
    };
  });
}

async function start() {
  $('start').disabled = true;
  try {
    const r = await fetch('/public/session', { method: 'POST' });
    const d = await r.json();
    if (!d.session_id) throw new Error(d.error || 'create failed');
    sid = d.session_id;
    store.add(sid);
    renderList();
    $('qrimg').src = '/v1/sessions/' + sid + '/qr.png?t=' + Date.now();
    $('start').style.display = 'none';
    $('qr').style.display = 'block';
    setState('等待扫码');
    poll();
  } catch (e) {
    $('start').disabled = false;
    alert('创建会话失败: ' + e.message);
  }
}

async function poll() {
  clearTimeout(timer);
  if (!sid) return;
  try {
    const r = await fetch('/public/session/' + sid);
    const d = await r.json();
    if (d.bound) {
      $('qr').style.display = 'none';
      $('start').style.display = 'block';
      $('start').textContent = '再绑一个';
      setState('绑定成功', 'ok');
      renderList();
      // The popup the user asked for: the id is what every later call needs.
      alert('绑定成功！\n\nsession_id:\n' + d.session_id + '\n\n已复制到剪贴板。');
      try { await navigator.clipboard.writeText(d.session_id); } catch (e) {}
      return;
    }
    if (d.status === 'scanned') setState('已扫码，请在手机上点确认', 'warn');
    else if (d.status === 'expired' || d.status === 'rejected') {
      setState('二维码已失效，请重新生成', 'warn');
      return;
    } else setState('等待扫码');
    $('qrimg').src = '/v1/sessions/' + sid + '/qr.png?t=' + Date.now();
  } catch (e) { /* keep polling */ }
  timer = setTimeout(poll, 2000);
}

$('start').onclick = start;
$('again').onclick = start;
renderList();
</script></body></html>"##;

/// `WXAPI_VERSION` > `/version.txt` (baked into the image) > the crate version.
fn version_label() -> String {
    if let Ok(value) = std::env::var("WXAPI_VERSION") {
        let value = value.trim().to_string();
        if !value.is_empty() {
            return value;
        }
    }
    if let Ok(value) = std::fs::read_to_string("/version.txt") {
        let value = value.trim().to_string();
        if !value.is_empty() {
            return value;
        }
    }
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

async fn landing() -> axum::response::Html<String> {
    axum::response::Html(LANDING.replace("__VERSION__", &version_label()))
}

/// Create a login session without the API key: this is the page an end user
/// opens once. The session id is 128 random bits, and it is the only handle.
async fn public_create(State(ctx): State<Ctx>) -> Result<Json<Value>, ApiError> {
    let (id, link) = ctx.service.create().await?;
    Ok(Json(json!({
        "session_id": id,
        "login_link": link,
        "qr_url": format!("/v1/sessions/{id}/qr.png"),
        "status": "pending",
    })))
}

async fn public_status(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = ctx
        .service
        .db()
        .session(&id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("unknown session {id}")))?;
    Ok(Json(json!({
        "session_id": row.id,
        "status": row.status,
        "bound": row.status == "bound",
        "own_username": row.own_username,
        "login_link": row.login_link,
        "device_name": row.device_name,
        "qr_url": format!("/v1/sessions/{}/qr.png", row.id),
    })))
}

/// `GET /v1/mochi` (API key): is the bridge on, where does it post, and what did
/// the last forward do? This answers "why did @mochi not reply" without logs.
async fn mochi_diag(State(ctx): State<Ctx>) -> Result<Json<Value>, ApiError> {
    let enabled = ctx.mochi.is_some();
    let callback = ctx
        .mochi
        .as_ref()
        .and_then(|m| m.callback.clone())
        .map(|url| {
            // Keep the bot id but hide everything else.
            url.split("//")
                .nth(1)
                .map(|rest| format!("https://{rest}"))
                .unwrap_or(url)
        });
    let pinned = ctx.mochi.as_ref().and_then(|m| m.session.clone());
    let resolved = ctx.service.mochi_session_id().ok().flatten();
    let bound = ctx.service.db().latest_bound_session().ok().flatten();
    let recent_forwards: Vec<Value> = ctx
        .service
        .mochi_history()
        .into_iter()
        .take(20)
        .map(|r| {
            json!({
                "at": r.at,
                "outcome": r.outcome,
                "chat_name": r.chat_name,
                "sender_name": r.sender_name,
                "image": r.image,
                "image_note": r.image_note,
            })
        })
        .collect();
    let last_send = ctx.mochi_sent.lock().unwrap().clone();
    let recent_sends: Vec<Value> = ctx
        .mochi_sends
        .lock()
        .unwrap()
        .iter()
        .take(20)
        .cloned()
        .collect();
    let last = ctx.service.mochi_last().map(|r| {
        json!({
            "at": r.at,
            "message_id": r.message_id,
            "outcome": r.outcome,
            "chat_name": r.chat_name,
            "sender_name": r.sender_name,
            "image": r.image,
            "image_note": r.image_note,
        })
    });
    Ok(Json(json!({
        "enabled": enabled,
        "callback": callback,
        "pinned_session": pinned,
        "session_in_use": resolved,
        "latest_bound_session": bound,
        "last_forward": last,
        "last_send": last_send,
        "recent_forwards": recent_forwards,
        "recent_sends": recent_sends,
        "hint": if !enabled {
            "WXAPI_MOCHI_SECRET missing or shorter than 16 characters"
        } else if callback.is_none() {
            "WXAPI_MOCHI_CALLBACK is empty: incoming messages are not sent to Mochi"
        } else if resolved.is_none() {
            "no bound session yet: open / and scan"
        } else {
            "ok"
        },
    })))
}

/// `GET /v1/proxy` (API key): can this process reach WeChat directly, and can it
/// reach it through the proxy? Both attempts happen here, in this container, so
/// "the host can but the container cannot" becomes a number, not a guess.
async fn proxy_diag(State(ctx): State<Ctx>) -> Json<Value> {
    let _ = &ctx;
    let started = std::time::Instant::now();
    let direct = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(("long.weixin.qq.com", 80u16)),
    )
    .await
    {
        Ok(Ok(_)) => json!({ "ok": true }),
        Ok(Err(e)) => json!({ "ok": false, "error": e.to_string() }),
        Err(_) => json!({ "ok": false, "error": "timed out after 5s" }),
    };
    let direct_ms = started.elapsed().as_millis();

    let started = std::time::Instant::now();
    let via_proxy = match tokio::time::timeout(
        std::time::Duration::from_secs(20),
        wxproto::proxy::connect("long.weixin.qq.com", 80),
    )
    .await
    {
        Ok(Ok(_)) => json!({ "ok": true }),
        Ok(Err(e)) => json!({ "ok": false, "error": format!("{e:#}") }),
        Err(_) => json!({ "ok": false, "error": "timed out after 20s" }),
    };
    let proxy_ms = started.elapsed().as_millis();

    let configured = wxproto::proxy::configured();
    Json(json!({
        "proxy": configured.map(|p| json!({
            "host": p.host,
            "port": p.port,
            "auth": p.user.is_some(),
        })),
        "direct": { "target": "long.weixin.qq.com:80", "ms": direct_ms, "result": direct },
        "through_proxy": { "target": "long.weixin.qq.com:80", "ms": proxy_ms, "result": via_proxy },
        "hint": if !wxproto::proxy::enabled() {
            "no proxy configured: WXAPI_PROXY is empty"
        } else if via_proxy["ok"] == json!(true) {
            "proxy works from inside this container"
        } else if direct["ok"] == json!(true) {
            "direct egress works, the proxy does not - check the proxy's allow-list for this host's egress IP"
        } else {
            "neither path reaches WeChat from this container"
        },
    }))
}

/// `POST /v1/sessions/import` (API key): take an `account.json` produced by
/// another install and adopt it as a bound session - no QR, no password.
async fn import_session(
    State(ctx): State<Ctx>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let raw = std::str::from_utf8(&body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "body is not UTF-8".into()))?;
    // Accept either the bare account object or {"account": {...}}.
    let json = match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(mut map)) => match map.remove("account") {
            Some(account) => account.to_string(),
            None => raw.to_string(),
        },
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "body must be JSON".into())),
    };
    let id = ctx.service.import_account(&json)?;
    Ok(Json(json!({
        "session_id": id,
        "status": "bound",
        "qr_url": format!("/v1/sessions/{id}/qr.png"),
    })))
}

/// `POST /v1/sessions/{id}/renew` (API key): secautoauth, no scan needed.
async fn renew_session(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(ctx.service.renew(&id).await?))
}

/// `GET /v1/debug/last-media` (API key): the raw content of the newest picture
/// or sticker message, plus a printable form.
async fn debug_last_media(State(ctx): State<Ctx>) -> Result<Json<Value>, ApiError> {
    let Some((kind, raw)) = ctx.service.last_media() else {
        return Ok(Json(json!({ "media": null })));
    };
    let as_text = String::from_utf8(raw.clone()).ok();
    Ok(Json(json!({
        "message_type": kind,
        "len": raw.len(),
        "utf8": as_text.is_some(),
        "text": as_text.as_deref().map(|t| t.chars().take(1200).collect::<String>()),
        "base64": BASE64.encode(&raw),
    })))
}

/// `GET /v1/debug/fetch-media` (API key): download and decrypt the newest media
/// message, reporting what came out.
async fn debug_fetch_media(
    State(ctx): State<Ctx>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    if query.get("raw").map(|v| v == "1").unwrap_or(false) {
        return match ctx.service.probe_media_raw().await {
            Ok((bytes, reply)) => Ok(Json(json!({
                "ok": true,
                "bytes": bytes.len(),
                "reply": reply,
                "base64": BASE64.encode(&bytes),
            }))),
            Err(e) => Ok(Json(json!({ "ok": false, "error": format!("{e:#}") }))),
        };
    }
    match ctx.service.probe_media().await {
        Ok(detail) => Ok(Json(json!({ "ok": true, "detail": detail }))),
        Err(e) => Ok(Json(json!({ "ok": false, "error": format!("{e:#}") }))),
    }
}

/// `GET /v1/debug/egress?host=..&port=..` (API key): TCP connect time to a host
/// directly and through the configured proxy - the number that says whether a
/// slow media hop is the proxy or the destination.
async fn debug_egress(
    State(_ctx): State<Ctx>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Json<Value> {
    let host = query.get("host").cloned().unwrap_or_else(|| "long.weixin.qq.com".into());
    let port: u16 = query.get("port").and_then(|p| p.parse().ok()).unwrap_or(80);
    let started = std::time::Instant::now();
    let direct = match tokio::time::timeout(
        std::time::Duration::from_secs(8),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(_)) => json!({ "ok": true, "ms": started.elapsed().as_millis() }),
        Ok(Err(e)) => json!({ "ok": false, "error": e.to_string() }),
        Err(_) => json!({ "ok": false, "error": "timed out" }),
    };
    let started = std::time::Instant::now();
    let proxied = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        wxproto::proxy::connect(&host, port),
    )
    .await
    {
        Ok(Ok(_)) => json!({ "ok": true, "ms": started.elapsed().as_millis() }),
        Ok(Err(e)) => json!({ "ok": false, "error": format!("{e:#}") }),
        Err(_) => json!({ "ok": false, "error": "timed out" }),
    };
    Json(json!({ "host": host, "port": port, "direct": direct, "through_proxy": proxied }))
}
