//! The multi-tenant runtime: one `Account` per bound session, each with its own
//! `Client`, its own sync loop and its own broadcast channel for `GET /events`.
//!
//! The lifecycle of a session is
//!
//! ```text
//! POST /v1/sessions            -> Account { phase: pending }, a QR is fetched
//! GET  /v1/sessions/{id}       -> scanned / approved while the phone acts
//! (approved)                   -> complete_login, account saved, sync starts
//! GET  /v1/sessions/{id}/events-> live messages from then on
//! DELETE /v1/sessions/{id}     -> logout, rows deleted
//! ```

use crate::db::Db;
use crate::fetch;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;
use wxproto::client::{Client, LoginStatus};
use wxproto::media::{self, StoredContact, StoredMessage};

/// How long a QR challenge keeps being replaced before the session is abandoned.
const LOGIN_DEADLINE: Duration = Duration::from_secs(15 * 60);
const QR_POLL: Duration = Duration::from_secs(2);

pub struct Account {
    pub id: String,
    pub device_name: String,
    pub client: Client,
    pub events: broadcast::Sender<Value>,
    pub shutdown: Arc<AtomicBool>,
    /// "pending" | "scanned" | "approved" | "bound" | "expired" | "rejected"
    pub phase: Arc<Mutex<&'static str>>,
}

/// The result of the most recent forward, shown by `GET /v1/mochi`.
#[derive(Clone)]
pub struct MochiReport {
    pub at: i64,
    pub message_id: String,
    pub outcome: String,
    /// What names the envelope actually carried, so "Mochi still shows an id"
    /// can be checked against what we sent.
    pub chat_name: String,
    pub sender_name: String,
    /// Why a picture could not be delivered, when one was attached to the message.
    pub image: Option<String>,
    /// What was actually attached ("jpeg 182 KB"), so "the model says it is
    /// unclear" can be checked against the bytes that were sent.
    pub image_note: Option<String>,
}

/// A Mochi custom-channel bridge: Mochi signs requests to us, we sign messages
/// back to its callback. See docs/MOCHI.md.
#[derive(Clone)]
pub struct Mochi {
    pub secret: String,
    /// Pin a session when several accounts are bound; otherwise the newest
    /// bound account is used, so scanning the QR is all a user has to do.
    pub session: Option<String>,
    /// Mochi's callback, `https://<mochi>/webhook/custom/<botId>`.
    pub callback: Option<String>,
    /// Shown as the account name in Mochi.
    pub name: String,
}

/// Where new messages are POSTed, in addition to the SSE stream.
#[derive(Clone)]
pub struct Webhook {
    pub url: String,
    /// When set, every body carries `x-wxapi-signature: sha256=<hex hmac>`.
    pub secret: Option<String>,
}

#[derive(Clone)]
pub struct Service {
    db: Db,
    incoming: PathBuf,
    device_base: String,
    device_type: Option<String>,
    public_base: Option<String>,
    max_sessions: usize,
    webhook: Option<Webhook>,
    mochi: Option<Mochi>,
    /// What the last Mochi callback attempt did, for `GET /v1/mochi`.
    mochi_last: Arc<Mutex<Option<MochiReport>>>,
    /// Newest first, so the picture report survives the text that follows it.
    mochi_history: Arc<Mutex<std::collections::VecDeque<MochiReport>>>,
    /// Decoded media, keyed by the descriptor's md5 (or file id): the same
    /// picture quoted five times is downloaded once.
    media_cache: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// route: the descriptor format is the one thing that cannot be guessed.
    last_media: Arc<Mutex<Option<(i32, Vec<u8>)>>>,
    http: reqwest::Client,
    accounts: Arc<Mutex<HashMap<String, Arc<Account>>>>,
}

impl Service {
    #[allow(clippy::too_many_arguments)] // wires the service together
    pub fn new(
        db: Db,
        incoming: PathBuf,
        device_base: String,
        device_type: Option<String>,
        public_base: Option<String>,
        max_sessions: usize,
        webhook: Option<Webhook>,
        mochi: Option<Mochi>,
    ) -> Self {
        Self {
            db,
            incoming,
            device_base,
            device_type,
            public_base,
            max_sessions: max_sessions.max(1),
            webhook,
            mochi,
            mochi_last: Arc::new(Mutex::new(None)),
            mochi_history: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            last_media: Arc::new(Mutex::new(None)),
            media_cache: Arc::new(Mutex::new(HashMap::new())),
            http: {
                let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
                if let Some(url) = crate::proxy_url() {
                    if let Ok(proxy) = reqwest::Proxy::all(&url) {
                        builder = builder.proxy(proxy);
                    }
                }
                builder.build().unwrap_or_default()
            },
            accounts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn mochi(&self) -> Option<&Mochi> {
        self.mochi.as_ref()
    }

    pub fn mochi_last(&self) -> Option<MochiReport> {
        self.mochi_last.lock().unwrap().clone()
    }

    /// Runs the inbound picture path on the newest media message and reports
    /// what came out, so the CDN round trip can be checked without a forward.
    pub async fn probe_media(&self) -> Result<String> {
        let (kind, raw) = self
            .last_media()
            .ok_or_else(|| anyhow!("no media message seen yet"))?;
        let id = self
            .db
            .latest_bound_session()?
            .ok_or_else(|| anyhow!("no bound session"))?;
        let account = self.ensure_loaded(&id)?;
        let detail = wxproto::media::probe_inbound_image(&account.client, &raw).await?;
        Ok(format!("type {kind}: {detail}"))
    }

    /// The raw downloaded object for the newest media message.
    pub async fn probe_media_raw(&self) -> Result<(Vec<u8>, String)> {
        let (_, raw) = self
            .last_media()
            .ok_or_else(|| anyhow!("no media message seen yet"))?;
        let id = self
            .db
            .latest_bound_session()?
            .ok_or_else(|| anyhow!("no bound session"))?;
        let account = self.ensure_loaded(&id)?;
        wxproto::media::download_inbound_raw(&account.client, &raw).await
    }

    pub fn last_media(&self) -> Option<(i32, Vec<u8>)> {
        if let Some(media) = self.last_media.lock().unwrap().clone() {
            return Some(media);
        }
        // Deployments restart the process, and the one thing a debugging session
        // needs is the message that was just received. Keep it on disk.
        let raw = std::fs::read(media_cache_path()).ok()?;
        let (kind, rest) = raw.split_first()?;
        Some((i32::from(*kind), rest.to_vec()))
    }

    pub fn mochi_history(&self) -> Vec<MochiReport> {
        self.mochi_history.lock().unwrap().iter().cloned().collect()
    }

    /// Adopt an existing `account.json`: build the session row, then start the
    /// sync loop. This is how a deployment gets an account without a scan (and
    /// without the version check the credential exchange enforces).
    pub fn import_account(&self, json: &str) -> Result<String> {
        let raw = wxproto::crypto::random::<16>().context("generate a session id")?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        self.db
            .insert_bound_session(&id, &self.computer_name(), json, now())?;
        self.ensure_loaded(&id)?;
        Ok(id)
    }

    /// The session replies go out from: the pinned one, else the newest bound.
    pub fn mochi_session_id(&self) -> Result<Option<String>> {
        match self.mochi.as_ref() {
            Some(mochi) => match &mochi.session {
                Some(pinned) if !pinned.trim().is_empty() => Ok(Some(pinned.clone())),
                _ => self.db.latest_bound_session(),
            },
            None => Ok(None),
        }
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    pub fn public_base(&self) -> Option<&str> {
        self.public_base.as_deref()
    }

    /// Start a login: a new session id, a real QR challenge from the service,
    /// and a background task that polls the phone's answer. The first challenge
    /// is requested here, so the caller gets a link it can show immediately.
    pub async fn create(&self) -> Result<(String, String)> {
        let pending = self
            .db
            .list_sessions()?
            .into_iter()
            .filter(|row| row.status == "pending")
            .count();
        if pending >= self.max_sessions {
            bail!(
                "too many pending logins ({}); finish or delete one first",
                self.max_sessions
            );
        }
        if let Some(kind) = &self.device_type {
            // Affects the next device profile the login generates.
            let _ = wxproto::client::set_default_device_type(kind);
        }
        let raw = wxproto::crypto::random::<16>().context("generate a session id")?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let now = now();
        self.db.create_session(&id, &self.computer_name(), now)?;

        let account = Arc::new(Account {
            id: id.clone(),
            device_name: self.computer_name(),
            client: Client::new(Duration::from_secs(30)),
            events: broadcast::channel(512).0,
            shutdown: Arc::new(AtomicBool::new(false)),
            phase: Arc::new(Mutex::new("pending")),
        });
        self.accounts
            .lock()
            .unwrap()
            .insert(id.clone(), account.clone());

        let name = self.computer_name();
        // One retry: the QR request crosses the same slow egress, and a single
        // stall should not surface to the page as "创建会话失败".
        let first = match account.client.start_qr_login(&name).await {
            Ok(attempt) => attempt,
            Err(first_error) => {
                eprintln!("qr request failed, retrying once: {first_error:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                account
                    .client
                    .start_qr_login(&name)
                    .await
                    .map_err(|e| anyhow::anyhow!("qr request failed twice: {e:#}"))?
            }
        };
        self.publish_qr(&account, &first)?;
        let link = first.login_link();

        let service = self.clone();
        let tag = id.clone();
        tokio::spawn(async move {
            if let Err(e) = service.run_login(account, first).await {
                eprintln!("login for {} ended: {e:#}", &tag[..8.min(tag.len())]);
            }
        });
        Ok((id, link))
    }

    /// What the phone shows. Deliberately a plain desktop name: the session id
    /// is an implementation detail, not something a login card should reveal.
    fn computer_name(&self) -> String {
        self.device_base.clone()
    }

    pub fn account(&self, id: &str) -> Option<Arc<Account>> {
        self.accounts.lock().unwrap().get(id).cloned()
    }

    /// The account for a bound session, loading it from SQLite on first use -
    /// that is what lets the process restart without asking for another scan.
    pub fn ensure_loaded(&self, id: &str) -> Result<Arc<Account>> {
        if let Some(account) = self.account(id) {
            return Ok(account);
        }
        let state = self
            .db
            .account(id)?
            .ok_or_else(|| anyhow!("session {id} is not bound yet"))?;
        let mut state = state;
        if let Ok(Some(cookie)) = self.db.cookie(id) {
            if !cookie.is_empty() {
                state.cookie = cookie;
            }
        }
        let client = Client::with_account(state, Duration::from_secs(30))?;
        let account = Arc::new(Account {
            id: id.to_string(),
            device_name: self.computer_name(),
            client,
            events: broadcast::channel(512).0,
            shutdown: Arc::new(AtomicBool::new(false)),
            phase: Arc::new(Mutex::new("bound")),
        });
        self.accounts
            .lock()
            .unwrap()
            .insert(id.to_string(), account.clone());
        self.spawn_sync(account.clone());
        Ok(account)
    }

    /// Restart recovery for logins that were still waiting for the phone:
    /// respawn the poll loop around the stored challenge.
    pub fn resume_logins(&self) -> Result<usize> {
        let mut resumed = 0usize;
        for (id, json) in self.db.resumable_logins()? {
            let Ok(pending) = serde_json::from_str::<wxproto::client::PendingQr>(&json) else {
                continue;
            };
            let age = pending.age_seconds(now() as u64);
            if age > 15 * 60 {
                let _ = self.db.set_status(&id, "expired", now());
                let _ = self.db.clear_attempt(&id);
                continue;
            }
            let Ok(attempt) = pending.attempt() else {
                continue;
            };
            let account = Arc::new(Account {
                id: id.clone(),
                device_name: self.computer_name(),
                client: Client::new(Duration::from_secs(30)),
                events: broadcast::channel(512).0,
                shutdown: Arc::new(AtomicBool::new(false)),
                phase: Arc::new(Mutex::new("pending")),
            });
            self.accounts.lock().unwrap().insert(id.clone(), account.clone());
            let service = self.clone();
            let tag = id.clone();
            tokio::spawn(async move {
                if let Err(e) = service.run_login(account, attempt).await {
                    eprintln!("resumed login for {} ended: {e:#}", &tag[..8.min(tag.len())]);
                }
            });
            resumed += 1;
        }
        Ok(resumed)
    }

    /// Restart recovery: every session that has credentials keeps syncing.
    pub fn resume(&self) -> Result<usize> {
        let ids = self.db.bound_sessions()?;
        let mut resumed = 0usize;
        for id in ids {
            if let Err(e) = self.ensure_loaded(&id) {
                eprintln!("cannot resume {}: {e:#}", &id[..8.min(id.len())]);
                continue;
            }
            resumed += 1;
        }
        Ok(resumed)
    }

    async fn run_login(
        &self,
        account: Arc<Account>,
        mut attempt: wxproto::client::LoginAttempt,
    ) -> Result<()> {
        let deadline = std::time::Instant::now() + LOGIN_DEADLINE;
        let computer_name = self.computer_name();
        let mut challenge_at = std::time::Instant::now();
        let mut last_note = std::time::Instant::now();
        loop {
            if std::time::Instant::now() > deadline {
                self.finish(&account, "expired").await?;
                return Ok(());
            }
            tokio::time::sleep(QR_POLL).await;
            match account.client.poll_login(&mut attempt).await {
                Ok(LoginStatus::Pending) => {
                    if last_note.elapsed() > Duration::from_secs(30) {
                        last_note = std::time::Instant::now();
                        println!(
                            "{}: waiting for a scan (challenge {}s old)",
                            &account.id[..8.min(account.id.len())],
                            challenge_at.elapsed().as_secs()
                        );
                    }
                }
                Ok(LoginStatus::Scanned) => self.set_phase(&account, "scanned")?,
                Ok(LoginStatus::Approved) => {
                    self.set_phase(&account, "approved")?;
                    match account.client.complete_login(&mut attempt).await {
                        Ok(state) => {
                            self.db.save_account(&account.id, &state, now())?;
                            let _ = self.db.clear_attempt(&account.id);
                            self.finish(&account, "bound").await?;
                            self.spawn_sync(account.clone());
                            // Warm the address book so display names resolve
                            // right away (and name-addressed sends work).
                            let service = self.clone();
                            let id = account.id.clone();
                            tokio::spawn(async move {
                                if let Err(e) = service.refresh_contacts(&id).await {
                                    eprintln!("contacts refresh after bind failed: {e:#}");
                                }
                            });
                            return Ok(());
                        }
                        Err(e) => {
                            let reason = format!("credential exchange failed: {e:#}");
                            eprintln!("{reason}");
                            let _ = self.db.set_error(&account.id, &reason);
                            self.finish(&account, "expired").await?;
                            return Ok(());
                        }
                    }
                }
                Ok(LoginStatus::Expired) => {
                    // A challenge only lives a few minutes: fetch another.
                    match account.client.start_qr_login(&computer_name).await {
                        Ok(fresh) => {
                            attempt = fresh;
                            challenge_at = std::time::Instant::now();
                            self.publish_qr(&account, &attempt)?;
                            println!(
                                "{}: challenge expired, requesting a new one",
                                &account.id[..8.min(account.id.len())]
                            );
                        }
                        Err(e) => {
                            eprintln!("qr refresh failed: {e:#}");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
                Ok(LoginStatus::Rejected) => {
                    self.finish(&account, "rejected").await?;
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("poll failed: {e:#}");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    }

    fn publish_qr(&self, account: &Account, attempt: &wxproto::client::LoginAttempt) -> Result<()> {
        let link = attempt.login_link();
        self.db.set_qr(&account.id, &link, &attempt.qr_png, now())?;
        // Persist the challenge itself, so a restart keeps polling the QR the
        // user is looking at instead of losing the scan.
        let pending = wxproto::client::PendingQr::capture(attempt, now() as u64);
        if let Ok(json) = serde_json::to_string(&pending) {
            let _ = self.db.save_attempt(&account.id, &json);
        }
        Ok(())
    }

    fn set_phase(&self, account: &Account, phase: &'static str) -> Result<()> {
        *account.phase.lock().unwrap() = phase;
        self.db.set_status(&account.id, phase, now())?;
        Ok(())
    }

    async fn finish(&self, account: &Account, phase: &'static str) -> Result<()> {
        *account.phase.lock().unwrap() = phase;
        self.db.set_status(&account.id, phase, now())?;
        if phase != "bound" {
            self.db.clear_qr(&account.id)?;
        }
        Ok(())
    }

    pub fn spawn_sync(&self, account: Arc<Account>) {
        let service = self.clone();
        tokio::spawn(async move {
            service.run_sync(account).await;
        });
    }

    /// Log out for real and forget the session.
    pub async fn logout(&self, id: &str) -> Result<()> {
        if let Some(account) = self.account(id) {
            let _ = account.client.logout().await;
            account.shutdown.store(true, Ordering::Relaxed);
            account.client.forget_account();
        }
        self.accounts.lock().unwrap().remove(id);
        self.db.delete_session(id)?;
        Ok(())
    }

    /// Contact display name -> username, using the cached address book.
    pub fn resolve(&self, id: &str, target: &str) -> Result<String> {
        self.db
            .resolve(id, target)?
            .ok_or_else(|| anyhow!("no contact matches {target:?}"))
    }

    /// Pull the address book and cache it. `sync_contacts` is cheap; the
    /// `initcontact` walk is the fallback for accounts where it is refused.
    pub async fn refresh_contacts(&self, id: &str) -> Result<usize> {
        let account = self.ensure_loaded(id)?;
        let list = match account.client.sync_contacts(20).await {
            Ok(list) if !list.is_empty() => list,
            _ => {
                let identities = account.client.contact_identities(60).await?;
                let mut out = Vec::new();
                for chunk in identities.chunks(2) {
                    if let Ok(found) = account.client.lookup_contacts(chunk).await {
                        out.extend(found);
                    }
                }
                out
            }
        };
        let stored: Vec<StoredContact> = list
            .into_iter()
            .map(|record| StoredContact {
                is_group: record.is_group,
                username: record.username,
                nickname: record.nickname,
                remark: record.remark,
            })
            .collect();
        self.db.replace_contacts(id, &stored)?;
        Ok(stored.len())
    }

    pub async fn send_text(&self, id: &str, to: &str, text: &str) -> Result<Value> {
        let account = self.ensure_loaded(id)?;
        let to = self.resolve(id, to)?;
        let receipt = account.client.send_text(&to, text).await?;
        Ok(json!({ "to": to, "receipt": receipt }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_media(
        &self,
        id: &str,
        to: &str,
        url: Option<&str>,
        path: Option<&str>,
        kind: MediaKind,
        seconds: u32,
        duration_ms: u32,
        keep: bool,
    ) -> Result<Value> {
        let account = self.ensure_loaded(id)?;
        let to = self.resolve(id, to)?;
        let (path, temporary) = self.media_source(url, path, keep).await?;
        let outcome = match kind {
            MediaKind::Image => media::send_image(&account.client, &to, path.as_path()).await,
            MediaKind::Video => {
                media::send_video(&account.client, &to, path.as_path(), seconds, None).await
            }
            MediaKind::Voice => {
                media::send_voice(&account.client, &to, path.as_path(), duration_ms).await
            }
            MediaKind::File => media::send_file(&account.client, &to, path.as_path()).await,
        };
        if temporary {
            let _ = std::fs::remove_file(&path);
        }
        Ok(json!({
            "to": to,
            "result": outcome?,
            "source": path.display().to_string(),
        }))
    }

    async fn media_source(
        &self,
        url: Option<&str>,
        path: Option<&str>,
        keep: bool,
    ) -> Result<(PathBuf, bool)> {
        match (url, path) {
            (Some(url), _) if !url.trim().is_empty() => {
                let got = fetch::download(url, &self.incoming, fetch::MAX_BYTES).await?;
                Ok((got.path, !keep))
            }
            (None, Some(path)) if !path.trim().is_empty() => Ok((PathBuf::from(path), false)),
            _ => bail!("give either \"path\" or \"url\""),
        }
    }

    pub async fn probe_image(&self, id: &str, to: &str, url: Option<&str>, path: Option<&str>) -> Result<Value> {
        let account = self.ensure_loaded(id)?;
        let (path, temporary) = self.media_source(url, path, false).await?;
        let report = media::probe_image(&account.client, to, path.as_path()).await;
        if temporary {
            let _ = std::fs::remove_file(&path);
        }
        Ok(json!({ "to": to, "report": report? }))
    }

    /// `secautoauth`: refresh the session without a scan. Exposed because a
    /// restart can leave a stale cookie and this is the cheap way back.
    pub async fn renew(&self, id: &str) -> Result<Value> {
        let account = self.ensure_loaded(id)?;
        let fresh = account
            .client
            .renew(&account.device_name)
            .await
            .map_err(|e| anyhow::anyhow!("renew failed: {e:#}"))?;
        self.db.save_account(id, &fresh, now())?;
        let _ = self.db.save_cookie(id, &fresh.cookie);
        Ok(json!({
            "ok": true,
            "own_username": fresh.own_username,
            "uin": fresh.uin,
        }))
    }

    pub async fn sync_now(&self, id: &str) -> Result<usize> {
        let account = self.ensure_loaded(id)?;
        self.sync_once(&account).await
    }
}

#[derive(Clone, Copy)]
pub enum MediaKind {
    Image,
    Video,
    Voice,
    File,
}

impl Service {
    async fn run_sync(&self, account: Arc<Account>) {
        let mut interval = Duration::from_secs(6);
        let mut first = true;
        let mut hot_until = tokio::time::Instant::now();
        loop {
            if account.shutdown.load(Ordering::Relaxed) {
                return;
            }
            tokio::time::sleep(interval).await;
            match self.sync_once(&account).await {
                Ok(count) => {
                    if first || count > 0 {
                        println!(
                            "{}: sync {} new messages",
                            &account.id[..8.min(account.id.len())],
                            count
                        );
                    }
                    first = false;
                    // The real clients hold a long link open and get pushed
                    // (newsync command 121); we poll instead. A fixed 8 s poll
                    // is 7.5 requests a minute forever - a pattern no desktop
                    // client makes. Stay fast for a minute after a message,
                    // then back off to ~25 s with jitter so the cadence is not
                    // a fixed clock.
                    let now_instant = tokio::time::Instant::now();
                    if count > 0 {
                        hot_until = now_instant + Duration::from_secs(90);
                        interval = Duration::from_secs(4 + jitter_secs(2));
                    } else if now_instant < hot_until {
                        interval = Duration::from_secs(6 + jitter_secs(3));
                    } else {
                        interval = Duration::from_secs(22 + jitter_secs(10));
                    }
                }
                Err(e) => {
                    let text = format!("{e:#}");
                    eprintln!(
                        "{}: sync failed: {text}",
                        &account.id[..8.min(account.id.len())]
                    );
                    // A stale cookie shows up as a transport-level parse error;
                    // secautoauth renews without a scan, so try that once.
                    let _ = self.db.set_error(&account.id, &text);
                    if text.contains("shortlink") || text.contains("-13") {
                        match account.client.renew(&account.device_name).await {
                            Ok(fresh) => {
                                eprintln!("renewed the session without a scan");
                                let _ = self.db.save_account(&account.id, &fresh, now());
                                let _ = self.db.save_cookie(&account.id, &fresh.cookie);
                                interval = Duration::from_secs(2);
                                continue;
                            }
                            Err(err) => {
                                let reason = format!("renew failed: {err:#}");
                                eprintln!("{reason}");
                                let _ = self.db.set_error(&account.id, &reason);
                            }
                        }
                    }
                    interval = Duration::from_secs(20);
                }
            }
        }
    }

    /// One sync page: persisted, fanned out to SSE subscribers, and POSTed to
    /// the webhook when one is configured.
    async fn sync_once(&self, account: &Account) -> Result<usize> {
        let own = account
            .client
            .account()
            .map(|state| state.own_username)
            .unwrap_or_default();
        let cursor = self.db.cursor(&account.id)?;
        let (messages, next) = account.client.sync_all(&cursor, 8).await?;
        let stored: Vec<StoredMessage> = messages
            .iter()
            .filter_map(|message| crate::stored_message(message, &own))
            .collect();
        if let Some(media) = stored
            .iter()
            .filter(|m| matches!(m.message_type, 3 | 47 | 49) && m.raw.is_some())
            .next_back()
        {
            let content = media.raw.clone().unwrap_or_default();
            let path = media_cache_path();
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut file = vec![media.message_type as u8];
            file.extend_from_slice(&content);
            let _ = std::fs::write(&path, file);
            *self.last_media.lock().unwrap() = Some((media.message_type, content));
        }
        let inserted = self.db.insert_messages(&account.id, &stored)?;
        // Names for people the address book does not know yet (group members
        // mostly): look a couple up per sync so the bridge can say who spoke.
        let known = self.db.contacts(&account.id).unwrap_or_default();
        let mut unknown: Vec<String> = stored
            .iter()
            .filter(|m| !m.outgoing)
            .map(|m| m.from.clone())
            .filter(|from| {
                !from.is_empty() && !known.iter().any(|c| &c.username == from)
            })
            .collect();
        unknown.sort();
        unknown.dedup();
        unknown.truncate(4);
        // Resolve *before* forwarding: the whole point is that Mochi never sees a
        // bare id for someone we could have named. Four lookups max, and a
        // failure just means the id is used as before.
        // Group members are usually not in the address book, so getcontact
        // cannot name them; the room roster can. One roster call names everyone
        // in that room at once.
        if !unknown.is_empty() {
            let mut groups: Vec<String> = stored
                .iter()
                .filter(|m| !m.outgoing && m.peer.ends_with("@chatroom"))
                .map(|m| m.peer.clone())
                .collect();
            groups.sort();
            groups.dedup();
            for room in groups.iter().take(2) {
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    account.client.room_members(room, 0),
                )
                .await
                {
                    Ok(Ok(roster)) => {
                        let rows: Vec<wxproto::media::StoredContact> = roster
                            .members
                            .iter()
                            .zip(roster.display_names.iter())
                            .filter_map(|(member, name)| {
                                let name = name.as_deref().filter(|n| !n.is_empty())?;
                                Some(wxproto::media::StoredContact {
                                    username: member.clone(),
                                    nickname: Some(name.to_string()),
                                    remark: None,
                                    is_group: false,
                                })
                            })
                            .collect();
                        if let Err(e) = self.db.upsert_contacts(&account.id, &rows) {
                            eprintln!("cannot cache room members: {e:#}");
                        }
                    }
                    Ok(Err(e)) => eprintln!("room roster failed for {room}: {e:#}"),
                    Err(_) => eprintln!("room roster timed out for {room}"),
                }
            }
        }
        if !unknown.is_empty() {
            for chunk in unknown.chunks(2) {
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    account.client.lookup_contacts(chunk),
                )
                .await
                {
                    Ok(Ok(found)) => {
                        let rows: Vec<wxproto::media::StoredContact> = found
                            .into_iter()
                            .map(|c| wxproto::media::StoredContact {
                                username: c.username,
                                nickname: c.nickname,
                                remark: c.remark,
                                is_group: c.is_group,
                            })
                            .collect();
                        if let Err(e) = self.db.upsert_contacts(&account.id, &rows) {
                            eprintln!("cannot cache contact names: {e:#}");
                        }
                    }
                    Ok(Err(e)) => eprintln!("contact lookup failed: {e:#}"),
                    Err(_) => eprintln!("contact lookup timed out"),
                }
            }
        }
        self.db.save_cursor(&account.id, &next)?;
        if let Some(state) = account.client.account() {
            let _ = self.db.save_cookie(&account.id, &state.cookie);
        }
        for message in &stored {
            let event = message_event(&account.id, &own, message);
            let _ = account.events.send(event.clone());
            if let Some(hook) = &self.webhook {
                self.deliver(hook.clone(), event);
            }
            if let Some(mochi) = &self.mochi {
                // Never hand the platform's own accounts to the bot: it will
                // answer them, they never answer back, and the loop is endless.
                let from_platform = crate::is_official_account(&message.from)
                    || crate::is_official_account(&message.peer);
                if !message.outgoing && !from_platform {
                    self.forward_to_mochi(mochi.clone(), &account.id, message, account.client.clone());
                }
            }
        }
        Ok(inserted)
    }

    /// WeChat -> Mochi: one signed envelope per incoming message.
    fn forward_to_mochi(
        &self,
        mochi: Mochi,
        session: &str,
        message: &StoredMessage,
        wx: wxproto::client::Client,
    ) {
        let Some(callback) = mochi
            .callback
            .clone()
            .filter(|url| !url.trim().is_empty())
        else {
            return;
        };
        let client = self.http.clone();
        let db = self.db.clone();
        let wx = wx;
        let session = session.to_string();
        let message = message.clone();
        let report = self.mochi_last.clone();
        let history = self.mochi_history.clone();
        let media_cache = self.media_cache.clone();
        tokio::spawn(async move {
            let contacts = db.contacts(&session).unwrap_or_default();
            let name_of = |who: &str| {
                contacts
                    .iter()
                    .find(|c| c.username == who)
                    .map(|c| c.display().to_string())
                    .unwrap_or_else(|| who.to_string())
            };
            let is_group = message.peer.ends_with("@chatroom");
            // A picture has to be fetched and decrypted before the model can see
            // it; the descriptor travels in `raw`. Failure is not fatal: the text
            // still says "[图片]" and the reason goes to the report.
            let mut images = Vec::new();
            let mut videos = Vec::new();
            let mut image_error: Option<String> = None;
            let mut image_note: Option<String> = None;
            if message.message_type == 43 {
                match &message.raw {
                    Some(raw) => {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(120),
                            wxproto::media::download_inbound_video(&wx, raw),
                        )
                        .await
                        {
                            Ok(Ok((mime, bytes, thumb, seconds))) => {
                                image_note = Some(format!(
                                    "{mime} {} KB{}",
                                    bytes.len() / 1024,
                                    seconds.map(|s| format!(", {s}s")).unwrap_or_default()
                                ));
                                if bytes.len() <= 12 * 1024 * 1024 {
                                    videos.push(json!({
                                        "name": format!("wechat-{}.mp4", message.at),
                                        "mimeType": mime,
                                        "data": BASE64.encode(&bytes),
                                    }));
                                } else {
                                    image_error = Some(format!("video is {} bytes", bytes.len()));
                                }
                                if let Some((thumb_mime, thumb_bytes)) = thumb {
                                    if thumb_bytes.len() <= 6 * 1024 * 1024 {
                                        images.push(json!({
                                            "name": format!("wechat-thumb-{}.jpg", message.at),
                                            "mimeType": thumb_mime,
                                            "data": BASE64.encode(&thumb_bytes),
                                        }));
                                    }
                                }
                            }
                            Ok(Err(e)) => image_error = Some(format!("{e:#}")),
                            Err(_) => image_error = Some("video download timed out".into()),
                        }
                    }
                    None => image_error = Some("no video descriptor on the message".into()),
                }
            }
            if message.message_type == 3 {
                match &message.raw {
                    Some(raw) => {
                        match tokio::time::timeout(
                            // getcdndns plus the download both cross the
                            // residential gateway; 25 s was not enough.
                            std::time::Duration::from_secs(90),
                            cached_image(media_cache.clone(), &wx, raw),
                        )
                        .await
                        {
                            Ok(Ok((mime, bytes))) if bytes.len() <= 6 * 1024 * 1024 => {
                                image_error = None;
                                image_note = Some(format!("{mime} {} KB", bytes.len() / 1024));
                                images.push(json!({
                                    "name": format!("wechat-{}.jpg", message.at),
                                    "mimeType": mime,
                                    "data": BASE64.encode(&bytes),
                                }));
                            }
                            Ok(Ok((_, bytes))) => {
                                image_error = Some(format!("picture is {} bytes", bytes.len()))
                            }
                            Ok(Err(e)) => image_error = Some(format!("{e:#}")),
                            Err(_) => image_error = Some("download timed out".into()),
                        }
                    }
                    None => image_error = Some("no descriptor on the message".into()),
                }
            }
            // A quote of a picture carries the picture's own descriptor; the
            // model should get the picture, not just the word "[图片]".
            if message.message_type == 49 && images.is_empty() {
                if let Some(content) = message.raw.as_deref().and_then(crate::quoted_content) {
                    if content.contains("<img") {
                        let fetched = match tokio::time::timeout(
                            std::time::Duration::from_secs(90),
                            cached_image(media_cache.clone(), &wx, content.as_bytes()),
                        )
                        .await
                        {
                            Ok(Ok(v)) => Some(v),
                            Ok(Err(e)) => {
                                eprintln!("quoted picture failed: {e:#}");
                                image_error.get_or_insert(format!("quoted picture: {e:#}"));
                                None
                            }
                            Err(_) => {
                                image_error.get_or_insert("quoted picture timed out".into());
                                None
                            }
                        };
                        if let Some((mime, bytes)) = fetched {
                            if bytes.len() <= 6 * 1024 * 1024 {
                                images.push(json!({
                                    "name": format!("wechat-quoted-{}.jpg", message.at),
                                    "mimeType": mime,
                                    "data": BASE64.encode(&bytes),
                                }));
                                if image_error.is_none() {
                                    image_note = Some(format!("quoted {mime} {} KB", bytes.len() / 1024));
                                }
                            }
                        }
                    }
                }
            }
            // Mochi has a structured quote field; send it instead of burying the
            // same thing in the text, so the model sees who is being answered.
            let quote = if message.message_type == 49 {
                message.raw.as_deref().and_then(crate::quoted_info)
            } else {
                None
            };
            let mut text = message.text.clone();
            if quote.is_some() {
                if let Some((_, rest)) = text.split_once('\n') {
                    text = rest.to_string();
                }
            }
            let body = json!({
                "type": "message",
                "id": mochi_message_id(&message),
                "chat": {
                    "id": message.peer,
                    "kind": if is_group { "group" } else { "dm" },
                    "name": name_of(&message.peer),
                },
                "sender": { "id": message.from, "name": name_of(&message.from) },
                "text": text,
                "quote": quote.map(|(who, quoted)| json!({
                    "senderName": who,
                    "text": quoted,
                    "isSelf": false,
                })),
                "images": images,
                "video": videos,
                "mentionsBot": !is_group || message.text.contains('@'),
                "addressesOthers": false,
                "timestamp": i64::from(message.at) * 1000,
                "replyMode": "async",
            });
            let raw = body.to_string();
            let ts = now_millis();
            let signature = mochi_sign(&mochi.secret, &ts, &raw);
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let outcome = match client
                .post(&callback)
                .header("content-type", "application/json")
                .header("x-mochi-timestamp", ts)
                .header("x-mochi-signature", signature)
                .body(raw)
                .send()
                .await
            {
                Ok(response) => format!("HTTP {}", response.status()),
                Err(e) => format!("error: {e:#}"),
            };
            println!(
                "mochi -> {} for {} (peer {}, at {}): {}",
                callback, id, message.peer, message.at, outcome
            );
            let entry = MochiReport {
                at: now(),
                message_id: id,
                outcome,
                chat_name: body["chat"]["name"].as_str().unwrap_or("").to_string(),
                sender_name: body["sender"]["name"].as_str().unwrap_or("").to_string(),
                image: image_error,
                image_note,
            };
            *report.lock().unwrap() = Some(entry.clone());
            let mut recent = history.lock().unwrap();
            recent.push_front(entry);
            while recent.len() > 20 {
                recent.pop_back();
            }
        });
    }

    /// Best effort, off the sync loop: three tries, then give up and say so.
    fn deliver(&self, hook: Webhook, event: Value) {
        let client = self.http.clone();
        tokio::spawn(async move {
            let body = event.to_string();
            let signature = hook.secret.as_deref().map(|secret| sign(secret, &body));
            for attempt in 0..3u32 {
                if attempt > 0 {
                    // 1 s, then 3 s: short enough to stay inside a chat's
                    // window, long enough to ride out a restarting receiver.
                    tokio::time::sleep(Duration::from_secs(if attempt == 1 { 1 } else { 3 })).await;
                }
                let mut request = client
                    .post(&hook.url)
                    .header("content-type", "application/json")
                    .header("user-agent", "wxapid-webhook/1")
                    .body(body.clone());
                if let Some(signature) = &signature {
                    request = request.header("x-wxapi-signature", format!("sha256={signature}"));
                }
                match request.send().await {
                    Ok(response) if response.status().is_success() => return,
                    Ok(response) => {
                        eprintln!("webhook {} answered HTTP {}", hook.url, response.status());
                    }
                    Err(e) => eprintln!("webhook {} failed: {e:#}", hook.url),
                }
            }
            eprintln!("webhook {} gave up after 3 attempts", hook.url);
        });
    }
}

/// The body every webhook receiver and every SSE subscriber sees.
pub fn message_event(session_id: &str, own_username: &str, message: &StoredMessage) -> Value {
    json!({
        "type": "message",
        "session_id": session_id,
        "event_id": event_id(session_id, message),
        "own_username": own_username,
        "peer": message.peer,
        "from": message.from,
        "outgoing": message.outgoing,
        "message_type": message.message_type,
        "text": message.text,
        "at": message.at,
        "received_at": now(),
    })
}

/// Stable per message, so a receiver can deduplicate a retried delivery.
fn event_id(session_id: &str, message: &StoredMessage) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    hasher.update(b"|");
    hasher.update(message.peer.as_bytes());
    hasher.update(b"|");
    hasher.update(message.from.as_bytes());
    hasher.update(b"|");
    hasher.update(message.at.to_string());
    hasher.update(b"|");
    hasher.update(message.text.as_bytes());
    hex16(&hasher.finalize())
}

fn sign(secret: &str, body: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body.as_bytes());
    hex16_32(&mac.finalize().into_bytes())
}

fn hex16(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn hex16_32(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Mochi's signature: `sha256=<hex HMAC-SHA256(secret, "<ts>.<body>")>`.
pub fn mochi_sign(secret: &str, timestamp: &str, body: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(format!("{timestamp}.{body}").as_bytes());
    format!(
        "sha256={}",
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

pub fn now_millis() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().to_string())
        .unwrap_or_else(|_| "0".into())
}

/// Stable per chat, so Mochi can deduplicate a retried delivery.
fn mochi_message_id(message: &StoredMessage) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(message.peer.as_bytes());
    hasher.update(b"|");
    hasher.update(message.from.as_bytes());
    hasher.update(b"|");
    hasher.update(message.at.to_string());
    hasher.update(b"|");
    hasher.update(message.text.as_bytes());
    let digest = hasher.finalize();
    format!(
        "wx-{}-{}",
        message.at,
        digest
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// One connection: read the request, answer 200, hand the bytes back.
    async fn one_request(listener: tokio::net::TcpListener) -> String {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buffer = vec![0u8; 8192];
        let mut total = 0usize;
        loop {
            let read = socket.read(&mut buffer[total..]).await.expect("read");
            if read == 0 {
                break;
            }
            total += read;
            if String::from_utf8_lossy(&buffer[..total]).contains("\r\n\r\n") {
                let text = String::from_utf8_lossy(&buffer[..total]).to_string();
                if let Some((head, _)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if total >= head.len() + 4 + length {
                        break;
                    }
                }
            }
        }
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
            .await
            .expect("write");
        String::from_utf8_lossy(&buffer[..total]).to_string()
    }

    #[tokio::test]
    async fn webhook_posts_the_documented_body_with_a_signature() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an ephemeral port");
        let address = listener.local_addr().expect("addr");
        let server = tokio::spawn(one_request(listener));

        let dir = std::env::temp_dir().join(format!("wxapid-hook-{}", std::process::id()));
        let db = Db::open(&dir.join("hook.db")).expect("db");
        let service = Service::new(
            db,
            dir.join("incoming"),
            "test".into(),
            None,
            None,
            4,
            Some(Webhook {
                url: format!("http://{address}/hook"),
                secret: Some("s3cret".into()),
            }),
            None,
        );

        let message = StoredMessage {
            peer: "wxid_a".into(),
            from: "wxid_a".into(),
            outgoing: false,
            message_type: 1,
            text: "在吗".into(),
            at: 1796975639,
            raw: None,
        };
        let event = message_event("sess-1", "wxid_me", &message);
        service.deliver(service.webhook.clone().unwrap(), event.clone());

        let request = server.await.expect("server task");
        assert!(request.starts_with("POST /hook HTTP/1.1"), "{request}");
        assert!(request.to_ascii_lowercase().contains("content-type: application/json"));
        let signature = sign("s3cret", &event.to_string());
        assert!(
            request.contains(&format!("x-wxapi-signature: sha256={signature}"))
                || request.contains(&format!("X-Wxapi-Signature: sha256={signature}")),
            "{request}"
        );
        assert!(request.contains("\"session_id\":\"sess-1\""), "{request}");
        assert!(request.contains("\"event_id\":\""), "{request}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// Where the newest media message is kept between restarts.
pub fn media_cache_path() -> PathBuf {
    match std::env::var("WXAPI_DB") {
        Ok(db) if !db.is_empty() => PathBuf::from(db)
            .parent()
            .map(|p| p.join("last-media.bin"))
            .unwrap_or_else(|| PathBuf::from("last-media.bin")),
        _ => PathBuf::from("last-media.bin"),
    }
}

/// A small spread so polling never lands on a metronome beat.
fn jitter_secs(span: u64) -> u64 {
    if span == 0 {
        return 0;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    nanos % (span + 1)
}

fn mime_of(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg".into()
    } else if bytes.starts_with(b"\x89PNG") {
        "image/png".into()
    } else if bytes.starts_with(b"GIF8") {
        "image/gif".into()
    } else {
        "application/octet-stream".into()
    }
}

/// Cached inbound picture download, keyed by the descriptor's md5 (or file id).
async fn cached_image(
    cache: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    wx: &wxproto::client::Client,
    content: &[u8],
) -> Result<(String, Vec<u8>)> {
    let descriptor = wxproto::media::parse_inbound_image(content)
        .ok_or_else(|| anyhow!("no image descriptor in the message"))?;
    let key = descriptor
        .md5
        .clone()
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| descriptor.file_id.clone());
    if let Some(bytes) = cache.lock().unwrap().get(&key).cloned() {
        return Ok((mime_of(&bytes), bytes));
    }
    let (mime, bytes) = wxproto::media::download_inbound_image(wx, content).await?;
    let mut guard = cache.lock().unwrap();
    if guard.len() > 64 || guard.values().map(|v| v.len()).sum::<usize>() > 64 * 1024 * 1024 {
        guard.clear();
    }
    guard.insert(key, bytes.clone());
    Ok((mime, bytes))
}
