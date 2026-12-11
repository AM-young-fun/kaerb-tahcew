//! The login state machine and the account operations built on it.
//!
//! Layout of one operation:
//!
//! ```text
//! Client::rpc(cgi, path, body)
//!   -> short_session()      handshake to long.weixin.qq.com:80, take the ticket
//!                           (cached ~50 min so most calls skip the handshake)
//!   -> AuthenticatedPacket  mm header + AES-CBC/GCM body
//!   -> short_exchange()     POST http://short.weixin.qq.com/mmtls/<rand>
//!   -> decode_reply()       verify policy, decrypt, inflate
//! ```
//!
//! Login is the only flow that uses the *prelogin* envelope (mode 12), which
//! carries its own ECDH exchange and needs no session keys.

use anyhow::Context;
use crate::business::{
    account_keys, check_envelope, prelogin_packet, profile_for_region_or_default, split,
    AuthenticatedPacket, Prelogin,
};
use crate::crypto::{random, Curve, Ecdh};
use crate::mmtls::{self, LongLink, ShortSession};
use crate::protobuf as p;
use crate::wire::{self, AddMessage, Contact, InitContactPage, SyncBatch};
pub use crate::wire::SendReceipt;
use crate::{DEFAULT_LONG_HOST, DEFAULT_SHORT_HOST};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The native client version word of WeChat 4.1.13.26 (`-227271398` as i32).
pub const CLIENT_VERSION: i32 = -227271398;
/// The profile the client advertises: a Linux desktop build.
// Report a Windows profile: the server should see an ordinary Windows PC, not the
// Linux build this crate is modelled on.
pub const DEVICE_TYPE: &str = "Windows 10";

/// What the client reports as its 设备类型. `DEVICE_TYPE` stays the default;
/// a binary may set this once at startup to present another platform profile.
/// The choice is baked into `AccountState`, so only a fresh login adopts it.
static DEVICE_TYPE_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_default_device_type(device_type: &str) -> Result<()> {
    let device_type = device_type.trim();
    ensure!(
        !device_type.is_empty() && device_type.len() <= 1024 && !device_type.contains('\0'),
        "invalid device type {device_type:?}"
    );
    let _ = DEVICE_TYPE_OVERRIDE.set(device_type.to_string());
    Ok(())
}

pub fn default_device_type() -> String {
    DEVICE_TYPE_OVERRIDE
        .get()
        .cloned()
        .unwrap_or_else(|| DEVICE_TYPE.to_string())
}

const SHORT_LINK_REUSE: Duration = Duration::from_secs(50 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub device_id: Vec<u8>,
    pub device_type: String,
    pub client_version: i32,
}

impl DeviceProfile {
    pub fn generate() -> Result<Self> {
        // The native client derives its device id from 16 random bytes, hex
        // encoded and truncated to 16 characters with an `l` prefix.
        let bytes = random::<16>()?;
        let id = format!("l{}", hex::encode(bytes)).into_bytes()[..16].to_vec();
        let profile = Self {
            device_id: id,
            device_type: default_device_type(),
            client_version: CLIENT_VERSION,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.device_id.len() == 16
                && !self.device_type.is_empty()
                && self.device_type.len() <= 1024
                && !self.device_type.contains('\0')
                && self.client_version == CLIENT_VERSION,
            "invalid native device profile"
        );
        Ok(())
    }
}

/// Accepted credentials. Secrets; persist them only where you trust the disk.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountState {
    pub device: DeviceProfile,
    pub uin: u32,
    pub own_username: String,
    pub cookie: Vec<u8>,
    pub session_key: Vec<u8>,
    /// Empty until a session renewal upgrades the account to main keys.
    pub request_key: Vec<u8>,
    pub response_key: Vec<u8>,
    /// AuthSect field 4. Lets a later run renew instead of re-scanning.
    #[serde(default)]
    pub auto_auth_key: Vec<u8>,
    pub key_info: Vec<u8>,
    pub long_host: String,
    pub short_host: String,
}

impl AccountState {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.uin != 0 && !self.own_username.is_empty() && self.own_username.len() <= 256,
            "invalid native account identity"
        );
        self.device.validate()?;
        ensure!(
            mmtls::validate_host(&self.long_host) && mmtls::validate_host(&self.short_host),
            "unsupported native host"
        );
        ensure!(
            self.cookie.len() <= 15
                && self.session_key.len() == 16
                && ((self.request_key.is_empty() && self.response_key.is_empty())
                    || (self.request_key.len() == 24 && self.response_key.len() == 24))
                && self.auto_auth_key.len() <= 1024 * 1024,
            "invalid native account keys"
        );
        Ok(())
    }
}

impl std::fmt::Debug for AccountState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountState")
            .field("uin", &self.uin)
            .field("own_username", &self.own_username)
            .field("session_keys", &"[redacted]")
            .finish()
    }
}

#[cfg(test)]
pub(crate) fn test_state() -> AccountState {
    AccountState {
        device: DeviceProfile::generate().unwrap(),
        uin: 1,
        own_username: "me".into(),
        cookie: vec![],
        session_key: vec![0u8; 16],
        request_key: vec![],
        response_key: vec![],
        auto_auth_key: vec![],
        key_info: vec![],
        long_host: DEFAULT_LONG_HOST.into(),
        short_host: DEFAULT_SHORT_HOST.into(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginStatus {
    Pending,
    Scanned,
    Approved,
    Rejected,
    Expired,
}

/// One live QR challenge.
pub struct LoginAttempt {
    pub device: DeviceProfile,
    pub computer_name: String,
    pub qr_png: Vec<u8>,
    pub identifier: Vec<u8>,
    pub notify_key: Vec<u8>,
    pub cookie: Vec<u8>,
    pub status: LoginStatus,
    pub credential3: Option<Vec<u8>>,
    pub credential4: Option<Vec<u8>>,
    /// The server asked for a LAN risk proof and we have already answered once.
    pub lan_uploaded: bool,
}

impl LoginAttempt {
    pub fn status(&self) -> LoginStatus {
        self.status
    }

    /// Rebuild an attempt that a phone already approved, so the credential
    /// exchange can be retried after a restart without another scan.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        device: DeviceProfile,
        computer_name: String,
        identifier: Vec<u8>,
        notify_key: Vec<u8>,
        cookie: Vec<u8>,
        status: LoginStatus,
        credential3: Option<Vec<u8>>,
        credential4: Option<Vec<u8>>,
    ) -> Result<Self> {
        ensure!(
            !identifier.is_empty() && identifier.len() <= 4096,
            "invalid login identifier"
        );
        ensure!(
            !notify_key.is_empty() && notify_key.len() <= 1024,
            "invalid notify key"
        );
        Ok(Self {
            device,
            computer_name,
            qr_png: Vec::new(),
            identifier,
            notify_key,
            cookie,
            status,
            credential3,
            credential4,
            lan_uploaded: false,
        })
    }

    /// The link the QR encodes, for terminals that cannot render an image.
    pub fn login_link(&self) -> String {
        use base64::Engine;
        format!(
            "https://login.weixin.qq.com/l/{}",
            base64::engine::general_purpose::STANDARD.encode(&self.identifier)
        )
    }
}

/// A live, not-yet-scanned challenge. Persisting it means a restart does not
/// invalidate the QR the user already has open.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingQr {
    pub device: DeviceProfile,
    pub computer_name: String,
    pub identifier: Vec<u8>,
    pub notify_key: Vec<u8>,
    pub cookie: Vec<u8>,
    /// Unix seconds when the challenge was created; used to age it out.
    pub created_unix: u64,
}

impl PendingQr {
    pub fn capture(attempt: &LoginAttempt, created_unix: u64) -> Self {
        Self {
            device: attempt.device.clone(),
            computer_name: attempt.computer_name.clone(),
            identifier: attempt.identifier.clone(),
            notify_key: attempt.notify_key.clone(),
            cookie: attempt.cookie.clone(),
            created_unix,
        }
    }

    /// Rebuild the attempt. The PNG is not stored here: the caller keeps the
    /// image on disk and reuses it.
    pub fn attempt(&self) -> Result<LoginAttempt> {
        LoginAttempt::restore(
            self.device.clone(),
            self.computer_name.clone(),
            self.identifier.clone(),
            self.notify_key.clone(),
            self.cookie.clone(),
            LoginStatus::Pending,
            None,
            None,
        )
    }

    pub fn age_seconds(&self, now_unix: u64) -> u64 {
        now_unix.saturating_sub(self.created_unix)
    }
}

/// An approved-but-not-yet-exchanged login, safe to persist between runs.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingAuth {
    pub device: DeviceProfile,
    pub computer_name: String,
    pub identifier: Vec<u8>,
    pub notify_key: Vec<u8>,
    pub cookie: Vec<u8>,
    pub credential3: Vec<u8>,
    pub credential4: Vec<u8>,
    pub long_host: String,
    pub short_host: String,
}

impl PendingAuth {
    /// Capture an approved attempt, if it carries both credentials.
    pub fn capture(attempt: &LoginAttempt, hosts: (String, String)) -> Option<Self> {
        Some(Self {
            device: attempt.device.clone(),
            computer_name: attempt.computer_name.clone(),
            identifier: attempt.identifier.clone(),
            notify_key: attempt.notify_key.clone(),
            cookie: attempt.cookie.clone(),
            credential3: attempt.credential3.clone()?,
            credential4: attempt.credential4.clone()?,
            long_host: hosts.0,
            short_host: hosts.1,
        })
    }

    pub fn attempt(&self) -> Result<LoginAttempt> {
        LoginAttempt::restore(
            self.device.clone(),
            self.computer_name.clone(),
            self.identifier.clone(),
            self.notify_key.clone(),
            self.cookie.clone(),
            LoginStatus::Approved,
            Some(self.credential3.clone()),
            Some(self.credential4.clone()),
        )
    }
}

struct CachedTicket {
    host: String,
    session: ShortSession,
    issued: Instant,
}

struct Inner {
    long_host: Mutex<String>,
    short_host: Mutex<String>,
    timeout: Duration,
    ticket: Mutex<Option<CachedTicket>>,
    account: Mutex<Option<AccountState>>,
    /// Certificate region learned from the last handshake: picks the pin.
    region: Mutex<u32>,
    /// Serializes handshakes so parallel callers do not stampede the server.
    handshake: tokio::sync::Mutex<()>,
    /// Port bound for the LAN risk proof, once the server asks for one.
    lan_port: Mutex<Option<u16>>,
    /// The installation device, used until an account supplies its own.
    device: Mutex<Option<DeviceProfile>>,
}

/// Cheap-to-clone handle over one account.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    pub fn new(timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                long_host: Mutex::new(DEFAULT_LONG_HOST.into()),
                short_host: Mutex::new(DEFAULT_SHORT_HOST.into()),
                timeout,
                ticket: Mutex::new(None),
                account: Mutex::new(None),
                region: Mutex::new(1),
                handshake: tokio::sync::Mutex::new(()),
                lan_port: Mutex::new(None),
                device: Mutex::new(None),
            }),
        }
    }

    pub fn with_account(state: AccountState, timeout: Duration) -> Result<Self> {
        state.validate()?;
        let client = Self::new(timeout);
        *client.inner.account.lock().unwrap() = Some(state);
        Ok(client)
    }

    /// Remember the installation device, so a restart - or the next challenge
    /// refresh - reports the same identity to the service instead of a new one
    /// every few minutes.
    pub fn set_device(&self, device: DeviceProfile) {
        *self.inner.device.lock().unwrap() = Some(device);
    }

    /// The account's device, else the pinned one, else a fresh profile.
    fn device(&self) -> Result<DeviceProfile> {
        if let Some(state) = self.account() {
            return Ok(state.device);
        }
        if let Some(device) = self.inner.device.lock().unwrap().clone() {
            return Ok(device);
        }
        DeviceProfile::generate()
    }

    pub fn account(&self) -> Option<AccountState> {
        self.inner.account.lock().unwrap().clone()
    }

    /// Bind a loaded account to this client, following its saved IDC pair.
    pub fn adopt(&self, state: AccountState) -> Result<()> {
        state.validate()?;
        self.set_hosts(&state.long_host.clone(), &state.short_host.clone())?;
        *self.inner.account.lock().unwrap() = Some(state);
        Ok(())
    }

    pub fn require_account(&self) -> Result<AccountState> {
        self.account()
            .ok_or_else(|| anyhow::anyhow!("not logged in"))
    }

    pub fn hosts(&self) -> (String, String) {
        (
            self.inner.long_host.lock().unwrap().clone(),
            self.inner.short_host.lock().unwrap().clone(),
        )
    }

    /// Adopt the IDC pair the login service redirected us to. The cached
    /// handshake belongs to the old host, so it is dropped.
    pub fn set_hosts(&self, long_host: &str, short_host: &str) -> Result<()> {
        ensure!(
            mmtls::validate_host(long_host) && mmtls::validate_host(short_host),
            "invalid redirected host"
        );
        *self.inner.long_host.lock().unwrap() = long_host.to_string();
        *self.inner.short_host.lock().unwrap() = short_host.to_string();
        self.invalidate_ticket();
        if let Some(account) = self.inner.account.lock().unwrap().as_mut() {
            account.long_host = long_host.to_string();
            account.short_host = short_host.to_string();
        }
        Ok(())
    }

    /// Start directly on a chosen pair instead of the default one.
    pub fn with_hosts(self, long_host: &str, short_host: &str) -> Result<Self> {
        self.set_hosts(long_host, short_host)?;
        Ok(self)
    }

    fn set_cookie(&self, cookie: Vec<u8>) {
        if let Some(state) = self.inner.account.lock().unwrap().as_mut() {
            state.cookie = cookie;
        }
    }

    /// Handshake (or reuse a ticket) and return a short-link session.
    async fn short_session(&self) -> Result<ShortSession> {
        let host = self.inner.long_host.lock().unwrap().clone();
        if let Some(short) = self.cached_ticket(&host) {
            return Ok(short);
        }
        let _guard = self.inner.handshake.lock().await;
        if let Some(short) = self.cached_ticket(&host) {
            return Ok(short);
        }
        let session = LongLink::connect(&host, self.inner.timeout).await?;
        let short = session.short.clone();
        *self.inner.region.lock().unwrap() = session.certificate_region;
        drop(session);
        *self.inner.ticket.lock().unwrap() = Some(CachedTicket {
            host,
            session: short.clone(),
            issued: Instant::now(),
        });
        Ok(short)
    }

    fn cached_ticket(&self, host: &str) -> Option<ShortSession> {
        let ticket = self.inner.ticket.lock().unwrap();
        let cached = ticket.as_ref()?;
        (cached.host == host && cached.issued.elapsed() < SHORT_LINK_REUSE)
            .then(|| cached.session.clone())
    }

    fn invalidate_ticket(&self) {
        *self.inner.ticket.lock().unwrap() = None;
    }

    /// One unauthenticated request over the business prelogin envelope.
    async fn prelogin(
        &self,
        cgi: u16,
        path: &str,
        plain: &[u8],
        cookie: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (reply, cookie, _code, _mode) = self.prelogin_inner(cgi, path, plain, cookie, true).await?;
        Ok((reply, cookie))
    }

    /// As [`Self::prelogin`], but a non-zero envelope code is returned instead of
    /// raised. Probing with a fabricated account always lands there (`-13`, the
    /// rejection happens before any CGI runs), and the payload is still worth
    /// reading - its shape is what a decoder has to handle.
    pub async fn prelogin_probe_code(
        &self,
        cgi: u16,
        path: &str,
        plain: &[u8],
        cookie: &[u8],
    ) -> Result<(Vec<u8>, i32, u32)> {
        let (reply, _cookie, code, mode) = self
            .prelogin_inner(cgi, path, plain, cookie, false)
            .await?;
        Ok((reply, code, mode))
    }

    /// Post a short-link packet, optionally retrying once on a transport
    /// failure.
    ///
    /// `retry` is off for the authenticated CGIs on purpose: the spec is explicit
    /// that a media range is submitted exactly once because an error *after*
    /// submission is an uncertain outcome - the request may have been served
    /// with only the reply lost, and `ClientMsgId` is a scheduling hash rather
    /// than an idempotency key. A retry there could double a message to the
    /// contact. The prelogin calls (challenge, poll, credential exchange) are
    /// safe to repeat.
    ///
    /// Observed live: `short.weixin.qq.com` resolved to a `198.18.x.x` fake
    /// address (a TUN proxy) and one connect timed out. The ticket is dropped
    /// first, so a retry re-handshakes instead of reusing a session the failure
    /// may have invalidated.
    async fn exchange(
        &self,
        path: &str,
        packet: &[u8],
        short_host: &str,
        retry: bool,
    ) -> Result<Vec<u8>> {
        let short = self.short_session().await?;
        match mmtls::short_exchange(&short, short_host, path, packet, self.inner.timeout).await {
            Ok(reply) => Ok(reply),
            Err(first) if retry => {
                eprintln!("[net] 短连接失败，重试一次 / short link failed, retrying once: {first:#}");
                self.invalidate_ticket();
                let short = self.short_session().await?;
                mmtls::short_exchange(&short, short_host, path, packet, self.inner.timeout).await
            }
            Err(error) => Err(error),
        }
    }

    async fn prelogin_inner(
        &self,
        cgi: u16,
        path: &str,
        plain: &[u8],
        cookie: &[u8],
        strict: bool,
    ) -> Result<(Vec<u8>, Vec<u8>, i32, u32)> {
        let region = *self.inner.region.lock().unwrap();
        let (profile, exact) = profile_for_region_or_default(region);
        if !exact {
            eprintln!(
                "服务端报告了未知证书区域 {region}，回退到全局固定密钥 / unknown cert region, falling back"
            );
        }
        let prepared = Prelogin::prepare(plain, &profile, &[])?;
        let packet = prelogin_packet(&prepared, cgi, profile.version, cookie)?;
        let short_host = self.inner.short_host.lock().unwrap().clone();
        let reply = self.exchange(path, &packet, &short_host, true).await?;
        let envelope = split(&reply)?;
        if strict {
            check_envelope(&envelope)?;
        }
        // The number in the header is advisory: the service routes on the URL
        // path (verified live - sending an arbitrary number still reaches the
        // CGI) and answers with its *own* canonical number for that path. So a
        // differing number is information, not a failure. The mode still must
        // match, since that is what the payload is encrypted with.
        if envelope.cgi != u64::from(cgi) {
            eprintln!(
                "[cgi] 请求 {cgi} 的回包标为 {}（服务端按路径分发，编号为顾问性质）",
                envelope.cgi
            );
        }
        if strict {
            ensure!(envelope.encryption == 12, "unexpected prelogin response policy");
        }
        let cookie = envelope.cookie.clone();
        let code = envelope.return_code as i32;
        // The service answers an unauthenticated call to an authenticated CGI in
        // its own mode, so fall back to the raw payload rather than giving up.
        let body = if envelope.encryption == 12 {
            prepared.decrypt_reply(&envelope.payload)?
        } else {
            envelope.payload.clone()
        };
        Ok((body, cookie, code, u32::from(envelope.encryption)))
    }

    /// One authenticated request.
    pub async fn rpc(&self, cgi: u16, path: &str, body: &[u8]) -> Result<Vec<u8>> {
        let state = self.require_account()?;
        let packet = AuthenticatedPacket::prepare(&state, cgi, body)?;
        let reply = self
            .exchange(path, &packet.packet, &state.short_host, false)
            .await?;
        let (plain, cookie) = packet.decode_reply(&reply)?;
        if !cookie.is_empty() {
            self.set_cookie(cookie);
        }
        Ok(plain)
    }

    // ----------------------------------------------------------------- login

    /// Ask for a QR challenge; the PNG bytes are what the user scans.
    pub async fn start_qr_login(&self, computer_name: &str) -> Result<LoginAttempt> {
        let device = self.device()?;
        let request = wire::qr_request(&device, computer_name)?;
        let (reply, cookie) = self
            .prelogin(502, "/cgi-bin/micromsg-bin/getloginqrcode", &request, &[])
            .await?;
        let qr = wire::decode_qr(&reply)?;
        Ok(LoginAttempt {
            device,
            computer_name: computer_name.to_string(),
            qr_png: qr.image,
            identifier: qr.identifier,
            notify_key: qr.notify_key,
            cookie,
            status: LoginStatus::Pending,
            credential3: None,
            credential4: None,
            lan_uploaded: false,
        })
    }

    /// Poll one challenge. Cheap and safe to repeat every couple of seconds.
    pub async fn poll_login(&self, attempt: &mut LoginAttempt) -> Result<LoginStatus> {
        ensure!(
            !matches!(attempt.status, LoginStatus::Rejected | LoginStatus::Expired),
            "login attempt is terminal"
        );
        let ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis(),
        )?;
        let request = wire::poll_request(&attempt.device, &attempt.identifier, ms)?;
        let (reply, cookie) = self
            .prelogin(
                503,
                "/cgi-bin/micromsg-bin/checkloginqrcode",
                &request,
                &attempt.cookie,
            )
            .await?;
        if !cookie.is_empty() {
            attempt.cookie = cookie;
        }
        let response = wire::decode_poll(&reply, &attempt.notify_key)?;

        // A LAN risk challenge is *not* approval: the server wants the phone to
        // reach this host over the local network. Counting it as approval ended
        // in "approved login lacks credentials" and burned a scan.
        if response.lan_challenge && matches!(response.status, Some(0..=2)) {
            if !attempt.lan_uploaded {
                attempt.lan_uploaded = true;
                match self.lan_upload(attempt).await {
                    Ok(token) => eprintln!(
                        "服务端要求局域网校验，已上报本机地址 (token {}…)",
                        &token[..token.len().min(8)]
                    ),
                    Err(e) => eprintln!("局域网校验上报失败 / LAN upload failed: {e:#}"),
                }
            }
            attempt.credential3 = None;
            attempt.credential4 = None;
            // The challenge is not itself a scan, so report what the status
            // really says: claiming Scanned before the phone ever scanned also
            // armed the sticky rule below and hid the difference.
            attempt.status = match response.status {
                Some(1) => LoginStatus::Scanned,
                Some(0) => LoginStatus::Pending,
                // a challenge alongside approval: still waiting on the proof
                _ => LoginStatus::Scanned,
            };
            return Ok(attempt.status);
        }

        if let Some(status) = response.status {
            attempt.status = match status {
                0 if attempt.status == LoginStatus::Scanned => LoginStatus::Scanned,
                0 => LoginStatus::Pending,
                1 => LoginStatus::Scanned,
                2 => LoginStatus::Approved,
                _ => LoginStatus::Rejected,
            };
            if attempt.status == LoginStatus::Approved {
                attempt.credential3 = response.credential3;
                attempt.credential4 = response.credential4;
            }
        }
        Ok(attempt.status)
    }

    /// Answer a LAN risk challenge with this host's primary IPv4 address.
    /// Bind, once, a port from the documented 8050..8100 range.
    ///
    /// The phone is told to reach this host there, and 8080 was reported while
    /// nothing listened on it. The listener only has to exist.
    async fn lan_listener(&self) -> Result<u16> {
        if let Some(port) = *self.inner.lan_port.lock().unwrap() {
            return Ok(port);
        }
        let port = match Self::spawn_lan_listener().await {
            Some(port) => port,
            None => {
                eprintln!("[lan] 8050..8100 全被占用，改用临时端口 / range busy, ephemeral");
                Self::spawn_lan_listener_on(0).await?
            }
        };
        *self.inner.lan_port.lock().unwrap() = Some(port);
        Ok(port)
    }

    /// Answer a LAN risk challenge with this host's address and a bound port.
    async fn lan_upload(&self, attempt: &mut LoginAttempt) -> Result<String> {
        let address =
            primary_local_ipv4().ok_or_else(|| anyhow::anyhow!("no local IPv4 address"))?;
        let port = self.lan_listener().await?;
        let request =
            wire::lan_request(&attempt.device, &attempt.identifier, &[(address.clone(), port)])?;
        let (reply, cookie) = self
            .prelogin(
                22312,
                "/cgi-bin/micromsg-bin/extdeviceuploadlaninfo",
                &request,
                &attempt.cookie,
            )
            .await?;
        if !cookie.is_empty() {
            attempt.cookie = cookie;
        }
        let token = wire::decode_lan(&reply)?;
        eprintln!(
            "[lan] 已上报 {address}:{port}（真的在监听），服务端 token {} 字节",
            token.len()
        );
        Ok(token)
    }

    /// Exchange an approved challenge for real credentials, retrying in place.
    ///
    /// The scan is the expensive part and the approval stays good for fifteen
    /// minutes, so a transport hiccup - a TUN proxy timing out was observed -
    /// must not cost the user a new scan. The 301 redirect is already retried
    /// inside a single attempt.
    pub async fn complete_login(&self, attempt: &mut LoginAttempt) -> Result<AccountState> {
        let mut last = None;
        for round in 0..3 {
            match self.complete_login_once(attempt).await {
                Ok(account) => return Ok(account),
                Err(e) => {
                    eprintln!("换凭证失败（第 {} 次）/ exchange failed: {e:#}", round + 1);
                    last = Some(e);
                    if round < 2 {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("exchange failed")))
    }

    async fn complete_login_once(&self, attempt: &mut LoginAttempt) -> Result<AccountState> {
        ensure!(
            attempt.status == LoginStatus::Approved,
            "login has not been approved"
        );
        let c3 = attempt
            .credential3
            .clone()
            .ok_or_else(|| anyhow::anyhow!("approved login lacks credentials"))?;
        let c4 = attempt
            .credential4
            .clone()
            .ok_or_else(|| anyhow::anyhow!("approved login lacks credentials"))?;
        let inner = Ecdh::generate_for(Curve::P224)?;
        let request = wire::manual_auth(
            &attempt.device,
            &attempt.computer_name,
            &c3,
            &c4,
            &inner.public()?,
            &[],
        )?;

        // The login service answers -301 when this network should talk to a
        // different IDC. It also hands back the host pair to use and a new
        // cookie; the credential exchange must then be repeated once.
        let mut cookie = attempt.cookie.clone();
        for redirected in 0..=1 {
            let (reply, next_cookie) = self
                .prelogin(
                    252,
                    "/cgi-bin/micromsg-bin/secmanualauth",
                    &request,
                    &cookie,
                )
                .await?;
            let fields = p::decode(&reply)?;
            let code = p::base_code(&fields)?;
            if code == -301 && redirected == 0 {
                let (long_host, short_host) = redirect(&fields)?;
                eprintln!("登录服务要求切换机房 / redirecting to {long_host} + {short_host}");
                self.set_hosts(&long_host, &short_host)?;
                if !next_cookie.is_empty() {
                    cookie = next_cookie;
                }
                continue;
            }
            if code != 0 {
                eprintln!("secmanualauth returned {code}");
                // The service usually explains itself; say so, since a bare
                // number is not actionable.
                if let Some(text) = wire::auth_error_text(&reply) {
                    eprintln!("服务端说明 / server says: {text}");
                }
            }
            match wire::auth_error_text(&reply) {
                Some(text) if code != 0 => {
                    ensure!(code == 0, "account authentication returned {code}: {text}")
                }
                _ => ensure!(code == 0, "account authentication returned {code}"),
            }
            // The reply carries the cookie the new session is actually bound
            // to. Renewal has always adopted it; dropping it here left every
            // later call presenting the pre-login cookie, which the service
            // answers -13 (SESSION_REJECTED) even for CGIs that cannot return
            // -13 themselves.
            if !next_cookie.is_empty() && next_cookie != cookie {
                eprintln!(
                    "[login] 登录回包下发了新的 cookie（{} -> {} 字节），已采用 / adopted the reply cookie",
                    cookie.len(),
                    next_cookie.len()
                );
                cookie = next_cookie;
            }
            let (long_host, short_host) = self.hosts();
            // A scan is the expensive part, so if the reply cannot be read the
            // shape has to be in the log: the phone's approval is persisted
            // separately, and a fix plus a restart retries this exchange without
            // asking for another scan.
            Self::describe_auth_reply(&reply, &inner);
            let account = reduce_auth(
                &reply,
                &inner,
                &attempt.device,
                &cookie,
                None,
                &long_host,
                &short_host,
            )
            .inspect_err(|_| Self::dump_auth_reply(&reply))?;
            account.validate()?;
            *self.inner.account.lock().unwrap() = Some(account.clone());
            attempt.status = LoginStatus::Approved;
            return Ok(account);
        }
        anyhow::bail!("native authentication redirect limit reached")
    }

    // ------------------------------------------------------------------ read

    /// Start a QR-less login: the service pushes a confirmation to the phone.
    /// Needs a previously saved account for its token and identity.
    pub async fn start_push_login(&self, computer_name: &str) -> Result<LoginAttempt> {
        let state = self.require_account()?;
        ensure!(
            !state.auto_auth_key.is_empty(),
            "no saved auto-auth token to push with"
        );
        let public_key = crate::crypto::generate_rsa_1024_public_pem()?;
        let request = wire::push_login(
            &state.device,
            &state.own_username,
            &state.auto_auth_key,
            &public_key,
        )?;
        let (reply, cookie) = self
            .prelogin(
                654,
                "/cgi-bin/micromsg-bin/pushloginurl",
                &request,
                &state.cookie,
            )
            .await?;
        let (identifier, notify_key) = wire::decode_push(&reply)?;
        LoginAttempt::restore(
            state.device.clone(),
            computer_name.to_string(),
            identifier,
            notify_key,
            cookie,
            LoginStatus::Pending,
            None,
            None,
        )
    }

    /// One line about what the auth reply actually contains, so a later failure can
/// be read off the log instead of guessed.
fn describe_auth_reply(reply: &[u8], inner: &Ecdh) {
    if let Ok(fields) = p::decode(reply) {
        eprintln!(
            "[login] auth reply: {} 字节, 顶层字段 {:?}, 密钥段 mask={:?}, 密钥信息 {} 字节",
            reply.len(),
            fields.iter().map(|f| f.number).collect::<Vec<_>>(),
            p::optional(&fields, 2).ok().flatten().map(|v| format!("{v:?}")),
            p::optional_data(&fields, 5)
                .ok()
                .flatten()
                .map(|b| b.len())
                .unwrap_or(0),
        );
        if let Ok(Some(raw)) = p::optional_data(&fields, 3) {
            if let Ok(auth) = p::decode(raw) {
                eprintln!(
                    "[login]   AuthSect 字段 {:?}, 其中字段 19={:?}（0x4 表示会话密钥被包了）",
                    auth.iter().map(|f| f.number).collect::<Vec<_>>(),
                    p::optional(&auth, 19).ok().flatten().map(|v| format!("{v:?}")),
                );
            }
        }
    }
    eprintln!("[login] 本地 P-224 公钥 {} 字节", inner.public().map(|p| p.len()).unwrap_or(0));
}

/// The raw bytes, when the reply could not be read at all.
fn dump_auth_reply(reply: &[u8]) {
    let head = &reply[..reply.len().min(128)];
    eprintln!(
        "[login] auth reply could not be read: {} 字节, 前 128: {}",
        reply.len(),
        hex::encode(head)
    );
}

/// Try the documented range; `None` when every port in it is taken.
async fn spawn_lan_listener() -> Option<u16> {
    for port in 8050u16..=8100 {
        if let Ok(listener) = tokio::net::TcpListener::bind(("0.0.0.0", port)).await {
            Self::serve_lan(listener);
            return Some(port);
        }
    }
    None
}

async fn spawn_lan_listener_on(port: u16) -> Result<u16> {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    let port = listener.local_addr()?.port();
    Self::serve_lan(listener);
    Ok(port)
}

fn serve_lan(listener: tokio::net::TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
}

/// Renew a saved session with `secautoauth`; no phone needed. Returns the
    /// refreshed account, which the caller must persist.
    /// Send a hand-built CGI request over the short link, with no account state
    /// needed. Handy for probing what the service does with a header field.
    pub async fn prelogin_probe(
        &self,
        cgi: u16,
        path: &str,
        plain: &[u8],
        cookie: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        self.prelogin(cgi, path, plain, cookie).await
    }

    pub async fn renew(&self, computer_name: &str) -> Result<AccountState> {
        let previous = self.require_account()?;
        ensure!(
            !previous.auto_auth_key.is_empty(),
            "no saved auto-auth token to renew with"
        );
        let inner = Ecdh::generate_for(Curve::P224)?;
        let request = wire::auto_auth(&previous, &inner.public()?, computer_name)
            .context("build the secautoauth request")?;
        let (reply, cookie) = self
            .prelogin(
                763,
                "/cgi-bin/micromsg-bin/secautoauth",
                &request,
                &previous.cookie,
            )
            .await
            .context("secautoauth exchange")?;
        eprintln!("[renew] reply {} bytes, head {:02x?}", reply.len(), &reply[..reply.len().min(32)]);
        let f = match p::decode(&reply) {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "[renew] undecodable reply: {} bytes, head {:02x?}: {e:#}",
                    reply.len(),
                    &reply[..reply.len().min(24)]
                );
                return Err(e);
            }
        };
        let code = p::base_code(&f).context("read the secautoauth return code")?;
        ensure!(code == 0, "secautoauth returned {code}");
        let (long_host, short_host) = self.hosts();
        let account = reduce_auth(
            &reply,
            &inner,
            &previous.device,
            &cookie,
            Some(&previous),
            &long_host,
            &short_host,
        )?;
        account.validate()?;
        *self.inner.account.lock().unwrap() = Some(account.clone());
        Ok(account)
    }

    /// One NewSync page. Pass the committed cursor; persist the returned one.
    pub async fn sync(&self, cursor: &[u8]) -> Result<SyncBatch> {
        let state = self.require_account()?;
        let request = wire::sync_request(cursor, &state.device.device_type, 6)?;
        let reply = self
            .rpc(138, "/cgi-bin/micromsg-bin/newsync", &request)
            .await?;
        wire::decode_sync(&reply, cursor)
    }

    /// Every sync page available right now, with the newest cursor.
    pub async fn sync_all(
        &self,
        cursor: &[u8],
        max_pages: usize,
    ) -> Result<(Vec<AddMessage>, Vec<u8>)> {
        let state = self.require_account()?;
        let mut cursor = cursor.to_vec();
        let mut messages = Vec::new();
        for _ in 0..max_pages {
            let batch = self.sync(&cursor).await?;
            for command in &batch.commands {
                if command.id == 5 {
                    // Not silent: a command we cannot decode used to disappear
                    // without a trace, which makes a missing message look like a
                    // quiet server.
                    match wire::decode_add_message(&command.payload, &state.own_username) {
                        Ok(message) => messages.push(message),
                        Err(e) => eprintln!("sync: unreadable command 5 dropped: {e:#}"),
                    }
                }
            }
            cursor = batch.cursor.clone();
            if !batch.continuation {
                break;
            }
        }
        Ok((messages, cursor))
    }

    /// Pull the contact stream (`contactsync`, CGI 8674) until it stops.
    ///
    /// This is the cheap way to enumerate an address book: a handful of stream
    /// pages instead of one `getcontact` call per two identities.
    pub async fn sync_contacts(&self, max_pages: usize) -> Result<Vec<Contact>> {
        let state = self.require_account()?;
        let mut cursor: Vec<u8> = Vec::new();
        let mut notify = 0u64;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for page in 0..max_pages {
            let scene = if page == 0 {
                wire::CONTACT_SCENE_LOGIN
            } else {
                wire::CONTACT_SCENE_CONTINUATION
            };
            let request = wire::contact_sync_request(&state, scene, notify, &cursor, &[])?;
            let reply = self
                .rpc(8674, "/cgi-bin/micromsg-bin/contactsync", &request)
                .await?;
            let batch = wire::decode_contact_sync(&reply)?;
        if std::env::var_os("WXPROTO_DEBUG_CONTACT").is_some() {
            eprintln!(
                "contactsync page {page}: {} entries, commands {:?}, cursor {} bytes, flags {:?}",
                batch.entries.len(),
                batch.entries.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
                batch.cursor.len(),
                batch.continue_flags
            );
        }
            if page == 0 {
                notify = batch.continue_flags.first().copied().unwrap_or(0);
            }
            for (command, payload) in &batch.entries {
                match *command {
                    wire::CONTACT_SYNC_MOD => {
                        if let Ok(contact) = wire::decode_contact(payload) {
                            if seen.insert(contact.username.clone()) {
                                out.push(contact);
                            }
                        }
                    }
                    wire::CONTACT_SYNC_DEL => {
                        if let Ok(raw) = std::str::from_utf8(payload) {
                            seen.remove(raw);
                            out.retain(|c: &Contact| c.username != raw);
                        }
                    }
                    _ => {}
                }
            }
            let more = batch.continue_flags.iter().any(|flag| *flag != 0);
            if !more || batch.cursor == cursor || batch.cursor.is_empty() {
                break;
            }
            cursor = batch.cursor;
        }
        Ok(out)
    }

    /// Walk the `initcontact` pages and return every identity in the account.
    pub async fn contact_identities(&self, max_pages: usize) -> Result<Vec<String>> {
        let state = self.require_account()?;
        let mut out = Vec::new();
        let (mut cseq, mut rseq) = (0u32, 0u32);
        for _ in 0..max_pages {
            let request = wire::init_contacts_request(&state.own_username, cseq, rseq)?;
            let reply = self
                .rpc(851, "/cgi-bin/micromsg-bin/initcontact", &request)
                .await?;
            let page: InitContactPage = wire::decode_init_contacts(&reply)?;
            out.extend(page.usernames.iter().cloned());
            let (nc, nr) = (page.contact_sequence, page.room_sequence);
            if !page.more || (nc == cseq && nr == rseq) {
                break;
            }
            cseq = nc;
            rseq = nr;
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Look up 1..=2 identities in full.
    /// The group catalog, paged. Complements the address book: a group that is
    /// not in the contact list still appears here.
    pub async fn sync_chatrooms(&self, max_pages: usize) -> Result<Vec<Contact>> {
        let state = self.require_account()?;
        let mut cursor: Vec<u8> = Vec::new();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..max_pages {
            let request = wire::chatroom_catalog_request(&state, &cursor)?;
            let reply = self
                .rpc(15595, "/cgi-bin/micromsg-bin/syncsimplechatroomdata", &request)
                .await?;
            let page = wire::decode_chatroom_catalog(&reply)?;
            for contact in page.contacts {
                if seen.insert(contact.username.clone()) {
                    out.push(contact);
                }
            }
            // `!more || next_cursor != sent_cursor` is the documented guard.
            if !page.more || page.cursor == cursor || page.cursor.is_empty() {
                break;
            }
            cursor = page.cursor;
            if page.wait_seconds > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(
                    u64::from(page.wait_seconds.min(5)),
                ))
                .await;
            }
        }
        Ok(out)
    }

    pub async fn lookup_contacts(&self, usernames: &[String]) -> Result<Vec<Contact>> {
        let state = self.require_account()?;
        let request = wire::contact_request(&state, usernames)?;
        let reply = self
            .rpc(182, "/cgi-bin/micromsg-bin/getcontact", &request)
            .await?;
        wire::decode_contacts(&reply, usernames)
    }

    /// Full member roster of a group (`getchatroommemberdetail`, CGI 551).
    /// Pass version 0 to force a full list.
    pub async fn room_members(&self, room_id: &str, version: u32) -> Result<wire::RoomRoster> {
        let state = self.require_account()?;
        let request = wire::room_request(&state, room_id, version)?;
        let reply = self
            .rpc(551, "/cgi-bin/micromsg-bin/getchatroommemberdetail", &request)
            .await?;
        wire::decode_room(&reply, room_id)
    }

    pub async fn heartbeat(&self, cursor: &[u8]) -> Result<wire::Heartbeat> {
        let state = self.require_account()?;
        let request = wire::heartbeat_request(&state, cursor)?;
        let reply = self
            .rpc(518, "/cgi-bin/micromsg-bin/heartbeat", &request)
            .await?;
        wire::decode_heartbeat(&reply)
    }

    // ----------------------------------------------------------------- write

    /// Send a plain text message to a contact or a group.
    pub async fn send_text(&self, destination: &str, content: &str) -> Result<SendReceipt> {
        let client_id = random::<4>().map(u32::from_le_bytes)? | 1;
        self.send_typed(destination, content, 1, client_id).await
    }

    pub async fn send_typed(
        &self,
        destination: &str,
        content: &str,
        msg_type: u32,
        client_id: u32,
    ) -> Result<SendReceipt> {
        let request =
            wire::typed_send_request(destination, content, msg_type, wire::unix_time()?, client_id)?;
        let reply = self
            .rpc(522, "/cgi-bin/micromsg-bin/newsendmsg", &request)
            .await?;
        wire::decode_send(&reply, destination, client_id).map_err(|e| {
            let head = &reply[..reply.len().min(96)];
            eprintln!(
                "[send] 回包解析失败 {e}；{} 字节，前 96: {}",
                reply.len(),
                hex::encode(head)
            );
            e
        })
    }

    /// Drop the in-memory account without telling the service, for when the
    /// session is already gone or the caller is shutting down anyway.
    pub fn forget_account(&self) {
        *self.inner.account.lock().unwrap() = None;
        self.invalidate_ticket();
    }

    pub async fn logout(&self) -> Result<()> {
        let state = self.require_account()?;
        let request = wire::logout_request(&state)?;
        self.rpc(282, "/cgi-bin/micromsg-bin/logout", &request).await?;
        self.invalidate_ticket();
        Ok(())
    }
}

/// This host's primary IPv4, without an interface-enumeration crate: connecting
/// a datagram socket makes the kernel pick the outbound address.
fn primary_local_ipv4() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("223.5.5.5:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4.to_string()),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn reduce_auth(
    plain: &[u8],
    inner: &Ecdh,
    device: &DeviceProfile,
    cookie: &[u8],
    previous: Option<&AccountState>,
    long_host: &str,
    short_host: &str,
) -> Result<AccountState> {
    let f = p::decode(plain)?;
    ensure!(p::base_code(&f)? == 0, "rejected auth response");
    let mask = u32::try_from(p::scalar(&f, 2)?)?;
    // A renewal (secautoauth) may come back without a key section: the existing
    // session keys stay valid, only the cookie and identity are refreshed.
    if mask & 1 == 0 {
        ensure!(previous.is_some(), "auth response has no key section");
    }
    let (uin, session, request_key, response_key, auto_auth_key, key_info) = if mask & 1 != 0 {
        let auth = p::data(&f, 3)?;
        let a = p::decode(auth)?;
        let uin = u32::try_from(p::scalar(&a, 1)?)?;
        ensure!(uin != 0, "auth UIN missing");
        let keys = account_keys(inner, auth)?;
        let token = p::optional_data(&a, 4)?
            .map(p::unbuffer)
            .transpose()?
            .unwrap_or_default();
        let key_info = p::optional_data(&a, 10)?
            .map(p::unbuffer)
            .transpose()?
            .unwrap_or_default();
        (uin, keys.0, keys.1, keys.2, token, key_info)
    } else {
        let previous = previous.expect("checked above");
        ensure!(previous.uin != 0, "renewal has no previous UIN");
        (
            previous.uin,
            previous.session_key.clone(),
            previous.request_key.clone(),
            previous.response_key.clone(),
            previous.auto_auth_key.clone(),
            previous.key_info.clone(),
        )
    };

    let mut own_username = previous
        .map(|p| p.own_username.clone())
        .unwrap_or_default();
    if let Some(account) = p::optional_data(&f, 4)? {
        let account = p::decode(account)?;
        if let Some(name) = p::optional_data(&account, 1)? {
            own_username = std::str::from_utf8(name)?.to_string();
        }
    }
    ensure!(!own_username.is_empty(), "auth response has no account name");

    let state = AccountState {
        device: device.clone(),
        uin,
        own_username,
        cookie: cookie.to_vec(),
        session_key: session,
        request_key,
        response_key,
        auto_auth_key,
        key_info,
        long_host: long_host.to_string(),
        short_host: short_host.to_string(),
    };
    state.validate()?;
    Ok(state)
}

/// Read the `-301` redirect: field 5 is a network record whose field 1 holds
/// `{1: source host, 2: replacement host}` entries.
fn redirect(fields: &[p::Field]) -> Result<(String, String)> {
    let network = p::decode(p::data(fields, 5)?)?;
    let hosts = p::decode(p::data(&network, 1)?)?;
    let mut pairs = Vec::new();
    for field in hosts.iter().filter(|f| f.number == 2) {
        let p::Value::Bytes(raw) = &field.value else {
            anyhow::bail!("invalid redirect entry");
        };
        let item = p::decode(raw)?;
        let source = std::str::from_utf8(p::data(&item, 1)?)?.to_string();
        let target = std::str::from_utf8(p::data(&item, 2)?)?.to_string();
        pairs.push((source, target));
    }
    let pick = |wanted: &str, hint: &str| -> Result<String> {
        if let Some((_, target)) = pairs.iter().find(|(source, _)| source == wanted) {
            ensure!(mmtls::validate_host(target), "unsupported redirect target");
            return Ok(target.clone());
        }
        if let Some((_, target)) = pairs
            .iter()
            .find(|(source, target)| source.contains(hint) && mmtls::validate_host(target))
        {
            return Ok(target.clone());
        }
        for (source, target) in &pairs {
            eprintln!("  redirect offered: {source} -> {target}");
        }
        anyhow::bail!("no redirect mapping for {wanted}")
    };
    let long_host = pick(DEFAULT_LONG_HOST, "long")?;
    let short_host = pick(DEFAULT_SHORT_HOST, "short")?;
    Ok((long_host, short_host))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_profile_shape() {
        let device = DeviceProfile::generate().unwrap();
        assert_eq!(device.device_id.len(), 16);
        assert!(device.device_id.starts_with(b"l"));
        assert_eq!(device.device_type, DEVICE_TYPE);
        let mut broken = device.clone();
        broken.device_id.pop();
        assert!(broken.validate().is_err());
    }
}
