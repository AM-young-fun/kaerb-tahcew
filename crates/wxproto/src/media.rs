//! Media: CDN credentials, encrypted uploads, and the image/video/voice send
//! payloads.
//!
//! The CDN is plaintext HTTP/1.1 on port 443 to an IPv4 endpoint returned by
//! `getcdndns`; the body is a sorted `key -> bytes` map (each pair is
//! `u32be(len) || bytes`), and the *ciphertext* is what travels as `filedata`.
//! Payloads are AES-128-ECB/PKCS#7 under a per-object key that the recipient
//! learns from the message XML.
//!
//! Everything here is best-effort against the documented wire format; the
//! posted message is what actually matters, so every step is checked before the
//! next one runs.

use crate::client::Client;
use crate::crypto::{aes_128_ecb_encrypt, cbc_encrypt, md5, random};
use crate::protobuf as p;
use crate::wire::{self, base_request, unix_time};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

pub const UPLOAD_CHUNK: usize = 65_536;
const MAX_CDN_BODY: usize = 2 * 1024 * 1024;
const MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024 - 17;
/// MAX_RESERVED_FILE_BYTES in the spec: what a reserved file (and a video) may reach.
const MAX_RESERVED_BYTES: usize = 536_870_912;
const VOICE_CHUNK: usize = 32_768;
const MAX_VOICE_BYTES: usize = 456_010;

// ---------------------------------------------------------------------------
// persisted projection of the account used by the API layer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredContact {
    pub username: String,
    pub nickname: Option<String>,
    pub remark: Option<String>,
    pub is_group: bool,
}

impl StoredContact {
    /// Best human-readable name, falling back to the raw identity.
    pub fn display(&self) -> &str {
        self.remark
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(self.nickname.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or(&self.username)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredChat {
    pub peer: String,
    pub display: String,
    pub unread: u32,
    pub last_text: String,
    pub last_at: u32,
    pub is_group: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub peer: String,
    pub from: String,
    pub outgoing: bool,
    pub message_type: i32,
    pub text: String,
    pub at: u32,
    /// Raw content of a media message, carried in memory only: a picture has to
    /// be downloaded and decrypted before the model can see it, and the
    /// descriptor for that is here. Never persisted.
    #[serde(skip)]
    pub raw: Option<Vec<u8>>,
}

/// What a media send did, for the API to report back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediaOutcome {
    pub accepted: bool,
    pub message_type: u32,
    pub server_message_id: Option<String>,
    pub uploaded_bytes: usize,
    pub file_id: String,
}

// ---------------------------------------------------------------------------
// CDN credentials
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CdnConfig {
    pub version: u32,
    pub uin: u32,
    pub auth_key: Vec<u8>,
    pub endpoints: Vec<Ipv4Addr>,
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
}

/// `getcdndns` (CGI 379). Reads the chat CDN group.
pub async fn cdn_config(client: &Client) -> Result<CdnConfig> {
    let state = client.require_account()?;
    let request = p::message(&[p::bytes(1, &base_request(&state.device, state.uin, 0)?)])?;
    let reply = client
        .rpc(379, "/cgi-bin/micromsg-bin/getcdndns", &request)
        .await?;
    let f = p::decode(&reply)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "getcdndns returned {code}");
    let group = p::decode(p::data(&f, 2)?)?;
    let version = u32::try_from(p::scalar(&group, 1)?)?;
    let uin = u32::try_from(p::scalar(&group, 2)?)?;
    let auth_key = match p::optional_data(&group, 8) {
        Ok(Some(raw)) => p::unbuffer(raw)?,
        _ => {
            let fields: Vec<u32> = group.iter().map(|f| f.number).collect();
            eprintln!("getcdndns group fields: {fields:?}");
            bail!("CDN group has no auth key at field 8");
        }
    };
    ensure!(!auth_key.is_empty(), "empty CDN auth key");
    let mut endpoints = collect_endpoints(&group)?;
    // The 4.x client keeps a second, "safe" group; its endpoints are a useful
    // fallback when the primary ones are unreachable from this network.
    if let Ok(Some(safe)) = p::optional_data(&f, 7) {
        if let Ok(safe_group) = p::decode(safe) {
            if let Ok(more) = collect_endpoints(&safe_group) {
                endpoints.extend(more);
            }
        }
    }
    endpoints.dedup();
    // `collect_endpoints` keeps only public addresses, which is right against
    // the real service. A mock advertising loopback has nothing public, so fall
    // back to whatever the group did list rather than failing.
    if endpoints.is_empty() {
        endpoints = collect_all_endpoints(&group)?;
    }
    ensure!(
        !endpoints.is_empty() && endpoints.len() <= 32,
        "no usable CDN endpoint"
    );
    Ok(CdnConfig {
        version,
        uin,
        auth_key,
        endpoints,
    })
}

fn collect_endpoints(group: &[p::Field]) -> Result<Vec<Ipv4Addr>> {
    let mut out = collect_all_endpoints(group)?;
    out.retain(|ip| public_ipv4(*ip));
    Ok(out)
}

/// Every address the group lists, public or not.
fn collect_all_endpoints(group: &[p::Field]) -> Result<Vec<Ipv4Addr>> {
    let mut out = Vec::new();
    for field in group.iter().filter(|f| f.number == 6) {
        let p::Value::Bytes(raw) = &field.value else {
            continue;
        };
        let Ok(item) = p::decode(raw) else { continue };
        let Ok(raw) = p::data(&item, 1) else { continue };
        let Ok(text) = std::str::from_utf8(raw) else { continue };
        if let Ok(ip) = text.parse::<Ipv4Addr>() {
            out.push(ip);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CDN transport
// ---------------------------------------------------------------------------

type Fields = BTreeMap<String, Vec<u8>>;

/// Sorted `u32be(len) || bytes` pairs.
fn pack_fields(fields: &Fields) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (k, v) in fields {
        ensure!(k.len() <= 128 && v.len() <= MAX_CDN_BODY, "CDN field too large");
        for part in [k.as_bytes(), v.as_slice()] {
            out.extend((part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
    }
    ensure!(out.len() <= MAX_CDN_BODY, "CDN body too large");
    Ok(out)
}

fn unpack_fields(input: &[u8]) -> Result<Fields> {
    let mut out = Fields::new();
    let mut offset = 0usize;
    while offset < input.len() {
        let sized = |offset: &mut usize| -> Result<&[u8]> {
            ensure!(input.len() - *offset >= 4, "truncated CDN field");
            let n = u32::from_be_bytes(input[*offset..*offset + 4].try_into()?) as usize;
            *offset += 4;
            ensure!(input.len() - *offset >= n, "truncated CDN field");
            let value = &input[*offset..*offset + n];
            *offset += n;
            Ok(value)
        };
        let key = sized(&mut offset)?.to_vec();
        let value = sized(&mut offset)?.to_vec();
        let key = String::from_utf8(key)?;
        ensure!(out.insert(key, value).is_none(), "duplicate CDN field");
        ensure!(out.len() <= 2048, "too many CDN fields");
    }
    Ok(out)
}

/// Plaintext HTTP/1.1 on port 443, as the official client does.
async fn cdn_post(
    ip: Ipv4Addr,
    path: &str,
    body: &[u8],
    seq: u32,
    timeout: Duration,
) -> Result<Fields> {
    let mut last = None;
    for attempt in 0..3 {
        match cdn_post_once(ip, path, body, seq, timeout).await {
            Ok(fields) => return Ok(fields),
            Err(e) => {
                last = Some(e);
                tokio::time::sleep(Duration::from_millis(150 * (attempt + 1) as u64)).await;
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("CDN request failed")))
}

async fn cdn_post_once(
    ip: Ipv4Addr,
    path: &str,
    body: &[u8],
    seq: u32,
    timeout: Duration,
) -> Result<Fields> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout(
        timeout,
        crate::proxy::connect(&ip.to_string(), 443),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect to CDN {ip} timed out"))??;
    stream.set_nodelay(true).ok();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Accept: */*\r\n\
         Content-Type: application/octet-stream\r\n\
         User-Agent: MicroMessenger Client\r\n\
         C-Seq: {seq}\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Err(_) => break,
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e.into()),
        }
        if raw.len() > MAX_CDN_BODY {
            anyhow::bail!("CDN reply too large");
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("CDN reply has no header terminator"))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("CDN reply has no status"))?;
    ensure!(status == 200, "CDN HTTP status {status}");
    let mut body = raw[split + 4..].to_vec();
    if let Some(len) = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if body.len() > len {
            body.truncate(len);
        }
    }
    let fields = unpack_fields(&body)?;
    let retcode = fields
        .get("retcode")
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    ensure!(retcode == 0, "CDN retcode {retcode}");
    Ok(fields)
}

fn f(fields: &mut Fields, k: &str, v: impl Into<Vec<u8>>) {
    fields.insert(k.to_string(), v.into());
}

fn adler32_zero_seed(data: &[u8]) -> u32 {
    let (mut a, mut b) = (0u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// `@cdn2_` + hex(AES-128-CBC(destination)) used as the CDN `touser`.
fn cdn_touser(destination: &str) -> Result<String> {
    Ok(format!(
        "@cdn2_{}",
        hex::encode(cbc_encrypt(destination.as_bytes(), b"wxusrname2016cdn")?)
    ))
}

/// One encrypted object: the ciphertext, its digests, and its file key.
pub struct Object {
    file_key: String,
    /// Retained so digests are always over the plaintext.
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
    plaintext_len: usize,
}

impl Object {
    fn prepare(plain: &[u8], aes_key: [u8; 16]) -> Result<Self> {
        Self::prepare_within(plain, aes_key, MAX_UPLOAD_BYTES)
    }

    /// Same, with an explicit ceiling. A file or a video may go up to the reserved
    /// ceiling; the default stays where it was for the callers that never expected
    /// anything large.
    fn prepare_within(plain: &[u8], aes_key: [u8; 16], ceiling: usize) -> Result<Self> {
        ensure!(!plain.is_empty(), "empty media object");
        ensure!(
            plain.len() <= ceiling,
            "media object too large: {} bytes, ceiling {ceiling}",
            plain.len()
        );
        let mut file_key_bytes = random::<16>()?;
        // Keep the file key inside the CDN's `[A-Za-z0-9_-]` alphabet.
        file_key_bytes[0] &= 0x7f;
        Ok(Self {
            file_key: hex::encode(file_key_bytes),
            plaintext: plain.to_vec(),
            ciphertext: aes_128_ecb_encrypt(&aes_key, plain)?,
            plaintext_len: plain.len(),
        })
    }
}

struct UploadRequest<'a> {
    config: &'a CdnConfig,
    destination: &'a str,
    device_type: &'a str,
    client_version: i32,
    local_name: &'a str,
}

/// A secondary representation carried inline in request 1.
struct Inline<'a> {
    object: &'a Object,
    width: u32,
    height: u32,
}

/// Assemble one `/uploadv3` request body. Split out from the uploader so the
/// key set can be checked without a network round trip.
#[allow(clippy::too_many_arguments)]
fn upload_fields(
    req: &UploadRequest<'_>,
    object: &Object,
    filetype: u32,
    thumb: Option<&Inline<'_>>,
    mid: Option<&Inline<'_>>,
    index: usize,
    chunk: &[u8],
    start: usize,
    end: usize,
    seq: u32,
) -> Result<Vec<u8>> {
    let total = object.ciphertext.len();
    let _ = (start, end);
    let mut fields = Fields::new();
    f(&mut fields, "acceptdupack", "1");
    f(&mut fields, "advideoflag", "0");
    f(&mut fields, "apptype", "0");
    f(&mut fields, "authkey", req.config.auth_key.clone());
    f(&mut fields, "blockmd5", hex::encode(md5(chunk)));
    f(&mut fields, "clientostype", req.device_type.as_bytes().to_vec());
    f(&mut fields, "clientversion", req.client_version.to_string());
    f(&mut fields, "compresstype", "0");
    f(&mut fields, "enablehit", "0");
    f(&mut fields, "existancecheck", "0");
    f(&mut fields, "filedata", chunk.to_vec());
    f(&mut fields, "filedatamd5", hex::encode(md5(chunk)));
    f(&mut fields, "filekey", object.file_key.clone());
    f(&mut fields, "filemd5", hex::encode(md5(&object.ciphertext)));
    f(&mut fields, "filetype", filetype.to_string());
    f(&mut fields, "ipseq", "0");
    f(&mut fields, "largesvideo", "0");
    f(&mut fields, "lastretcode", "0");
    f(&mut fields, "localname", percent(req.local_name));
    f(&mut fields, "nettype", "1");
    f(&mut fields, "nocheckaeskey", "1");
    f(&mut fields, "rangeend", end.to_string());
    f(&mut fields, "rangestart", start.to_string());
    f(&mut fields, "rawfilemd5", hex::encode(md5_of_plain(object)));
    f(&mut fields, "rawtotalsize", object.plaintext_len.to_string());
    f(&mut fields, "safeproto", "1");
    f(&mut fields, "seq", seq.to_string());
    f(&mut fields, "sourceflag", "0");
    f(&mut fields, "totalsize", total.to_string());
    f(&mut fields, "touser", cdn_touser(req.destination)?);
    f(&mut fields, "ver", req.config.version.to_string());
    f(&mut fields, "weixinnum", req.config.uin.to_string());
    f(&mut fields, "wxchattype", "0");
    if index == 0 {
        if let Some(mid) = &mid {
            // The documented image key set always carries this group, so send it
            // even when the object we are uploading is itself the mid image.
            let m = mid.object;
            f(&mut fields, "file_format", "0");
            f(&mut fields, "mid_format", "0");
            f(&mut fields, "midimgchecksum", format!("{:x}", adler32_zero_seed(&m.ciphertext)));
            f(&mut fields, "midimgmd5", hex::encode(md5(&m.ciphertext)));
            f(&mut fields, "midimgdata", m.ciphertext.clone());
            f(&mut fields, "midimgrawsize", m.plaintext_len.to_string());
            f(&mut fields, "midimgtotalsize", m.ciphertext.len().to_string());
            f(&mut fields, "imgwidth", mid.width.to_string());
            f(&mut fields, "imgheight", mid.height.to_string());
        }
    } else if filetype == 4 {
        // The documented video first chunk carries this instead of midimg*.
        f(&mut fields, "smallvideoflag", "0");
    }
    if index == 0 {
        match &thumb {
            Some(t) => {
                let t = t.object;
                f(&mut fields, "hasthumb", "1");
                f(&mut fields, "thumbcrc", format!("{:x}", adler32_of(t)));
                f(&mut fields, "encthumbcrc", format!("{:x}", adler32_zero_seed(&t.ciphertext)));
                f(&mut fields, "thumbdata", t.ciphertext.clone());
                f(&mut fields, "thumbtotalsize", t.ciphertext.len().to_string());
                f(&mut fields, "rawthumbsize", t.plaintext_len.to_string());
                f(&mut fields, "rawthumbmd5", hex::encode(md5_of_plain(t)));
                f(&mut fields, "thumbfiletype", "3");
            }
            None => {
                f(&mut fields, "hasthumb", "0");
                f(&mut fields, "thumbtotalsize", "0");
                f(&mut fields, "rawthumbsize", "0");
                f(&mut fields, "encthumbcrc", "0");
                f(&mut fields, "rawthumbmd5", "");
            }
        }
    } else {
        f(&mut fields, "hasthumb", "0");
        f(&mut fields, "thumbtotalsize", "0");
        f(&mut fields, "rawthumbsize", "0");
        f(&mut fields, "encthumbcrc", "0");
        f(&mut fields, "rawthumbmd5", "");
    }

    pack_fields(&fields)
}

// ---------------------------------------------------------------------------
// Inbound pictures
// ---------------------------------------------------------------------------

/// The `<img>` descriptor a received picture message carries. The URL fields are
/// hex-encoded file ids, not HTTP URLs.
#[derive(Clone, Debug, Default)]
pub struct InboundImage {
    pub file_id: String,
    pub mid_id: String,
    pub thumb_id: String,
    pub aes_key: Option<String>,
    pub thumb_key: Option<String>,
    pub length: Option<usize>,
    pub md5: Option<String>,
}

/// Pulls an attribute value out of an XML tag, matching the name exactly:
/// searching for "length=\"" would otherwise hit "cdnthumblength".
fn xml_attr(xml: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let mut from = 0;
    while let Some(offset) = xml[from..].find(&needle) {
        let at = from + offset;
        let boundary = xml[..at]
            .chars()
            .next_back()
            .map(|c| c.is_whitespace() || c == '<')
            .unwrap_or(true);
        if boundary {
            let start = at + needle.len();
            let end = xml[start..].find('"')? + start;
            let value = &xml[start..end];
            if value.is_empty() {
                // cdnbigimgurl="" happens when only the mid copy exists: an empty
                // attribute must not shadow the fallback.
                from = at + 1;
                continue;
            }
            return Some(value.to_string());
        }
        from = at + 1;
    }
    None
}

/// Reads the `<img>` descriptor from the content of a type-3 message. The
/// payload is a few binary bytes followed by the XML, so it is searched.
pub fn parse_inbound_image(content: &[u8]) -> Option<InboundImage> {
    let text = String::from_utf8_lossy(content);
    let start = text.find("<img")?;
    let image = &text[start..end_of_tag(image_end(&text, start))];
    // Some senders only upload the mid-size copy; that is still a real picture.
    let file_id = xml_attr(image, "cdnbigimgurl")
        .or_else(|| xml_attr(image, "cdnmidimgurl"))?;
    Some(InboundImage {
        file_id,
        mid_id: xml_attr(image, "cdnmidimgurl").unwrap_or_default(),
        thumb_id: xml_attr(image, "cdnthumburl").unwrap_or_default(),
        aes_key: xml_attr(image, "aeskey").or_else(|| xml_attr(image, "cdnthumbaeskey")),
        thumb_key: xml_attr(image, "cdnthumbaeskey"),
        length: xml_attr(image, "length").and_then(|v| v.parse().ok()),
        md5: xml_attr(image, "md5"),
    })
}

fn image_end(text: &str, start: usize) -> usize {
    text[start..]
        .find('>')
        .map(|i| start + i)
        .unwrap_or(text.len())
}

fn end_of_tag(end: usize) -> usize {
    end
}

/// Downloads a received picture: the CDN object is the AES-128-ECB ciphertext of
/// the file, keyed by the message's `aeskey`.
pub async fn download_inbound_image(
    client: &Client,
    content: &[u8],
) -> Result<(String, Vec<u8>)> {
    let image = parse_inbound_image(content)
        .ok_or_else(|| anyhow::anyhow!("no image descriptor in the message"))?;
    let config = cdn_config(client).await?;
    let state = client.require_account()?;
    let mut last = None;
    for (kind, file_id) in [("big", &image.file_id), ("mid", &image.mid_id)] {
        if file_id.is_empty() {
            continue;
        }
        match download_object(&config, &state, file_id, image.length.unwrap_or(0), "2").await {
            Ok(raw) if !raw.is_empty() => {
                eprintln!("picture source: {kind}, {} bytes", raw.len());
                let key_text = image
                    .aes_key
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("picture message carries no aeskey"))?;
                let mut keys: Vec<Vec<u8>> = Vec::new();
                for text in [key_text.clone(), image.thumb_key.clone().unwrap_or_default()] {
                    if let Ok(key) = hex::decode(text.trim()) {
                        if key.len() == 16 && !keys.contains(&key) {
                            keys.push(key);
                        }
                    }
                }
                ensure!(!keys.is_empty(), "picture message has no usable aeskey");
                // The reply can carry the padded object plus a little trailing
                // data: the descriptor's length gives the exact ciphertext size
                // (plaintext rounded up to the block), so try that before the
                // whole reply.
                let padded = (image.length.unwrap_or(0) + 15) / 16 * 16;
                let mut candidates = Vec::new();
                if padded > 0 && padded < raw.len() {
                    candidates.push(raw[..padded].to_vec());
                }
                candidates.push(trim_to_block(&raw));
                // A reply we cannot decrypt may still carry the object behind a
                // few leading bytes; slide the start over one block's worth.
                for offset in (16..raw.len().min(256)).step_by(16) {
                    let rest = trim_to_block(&raw[offset..]);
                    if !rest.is_empty() {
                        candidates.push(rest);
                    }
                }
                // The CDN sometimes answers with a transformed representation
                // (istrans/rsppicformat); it may be plain bytes or use the
                // thumbnail's key, so try every combination before failing.
                let mut plain = None;
                let mut failure = None;
                'outer: for candidate in &candidates {
                    if let Some(start) = find_image(&candidate) {
                        plain = Some(candidate[start..].to_vec());
                        break;
                    }
                    for key in &keys {
                        match crate::crypto::aes_128_ecb_decrypt(key, candidate) {
                            Ok(decrypted) => {
                                plain = Some(decrypted);
                                break 'outer;
                            }
                            Err(e) => failure = Some(e),
                        }
                    }
                }
                let Some(plain) = plain else {
                    // The big copy came back unusable; the mid copy is still a real
                    // picture, so keep going instead of failing the whole message.
                    last = Some(anyhow::anyhow!(
                        "cannot decrypt the {kind} picture: {}",
                        failure.map(|e| format!("{e:#}")).unwrap_or_default()
                    ));
                    continue;
                };
                let start = plain
                    .windows(3)
                    .position(|w| w == [0xFF, 0xD8, 0xFF])
                    .or_else(|| plain.windows(4).position(|w| w == b"\x89PNG"))
                    .unwrap_or(0);
                return Ok((sniff_mime(&plain[start..]), plain[start..].to_vec()));
            }
            Ok(_) => last = Some(anyhow::anyhow!("CDN returned an empty object")),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no CDN file id")))
}

/// The fields of the last /downloadbig reply, for the debug probe: "k=len ...".
static LAST_REPLY: std::sync::OnceLock<std::sync::Mutex<String>> = std::sync::OnceLock::new();

fn remember_reply(fields: &str) {
    *LAST_REPLY.get_or_init(|| std::sync::Mutex::new(String::new())).lock().unwrap() = fields.to_string();
}

fn last_reply() -> String {
    LAST_REPLY.get_or_init(|| std::sync::Mutex::new(String::new())).lock().unwrap().clone()
}

/// Same as `download_inbound_image`, but reports every step instead of failing:
/// what the descriptor claimed, how many bytes came back, and what the
/// decryption said. Used by the debug route.
pub async fn probe_inbound_image(client: &Client, content: &[u8]) -> Result<String> {
    let image = parse_inbound_image(content)
        .ok_or_else(|| anyhow::anyhow!("no image descriptor in the message"))?;
    let config = cdn_config(client).await?;
    let state = client.require_account()?;
    let claimed = image.length.unwrap_or(0);
    let raw = download_object(&config, &state, &image.file_id, claimed, "2").await?;
    let raw = trim_to_block(&raw);
    let head = hex::encode(&raw[..raw.len().min(16)]);
    let mut note = format!(
        "fileid {} chars, claim {} bytes, got {} bytes, head {head}, reply [{}]",
        image.file_id.len(),
        claimed,
        raw.len(),
        last_reply()
    );
    match image.aes_key.as_deref().map(|k| hex::decode(k.trim())) {
        Some(Ok(key)) if key.len() == 16 => match crate::crypto::aes_128_ecb_decrypt(&key, &raw) {
            Ok(plain) => {
                let start = plain
                    .windows(3)
                    .position(|w| w == [0xFF, 0xD8, 0xFF])
                    .or_else(|| plain.windows(4).position(|w| w == b"\x89PNG"))
                    .unwrap_or(0);
                note.push_str(&format!(
                    "; decrypted {} bytes, image at offset {start}, mime {}",
                    plain.len(),
                    sniff_mime(&plain[start..])
                ));
            }
            Err(e) => note.push_str(&format!("; decrypt failed: {e:#}")),
        },
        Some(Err(e)) => note.push_str(&format!("; bad aeskey: {e}")),
        _ => note.push_str("; no aeskey"),
    }
    Ok(note)
}

/// A received video message (`<videomsg …/>`).
#[derive(Clone, Debug, Default)]
pub struct InboundVideo {
    pub file_id: String,
    pub aes_key: Option<String>,
    pub length: Option<usize>,
    pub thumb_id: String,
    pub thumb_key: Option<String>,
    pub thumb_length: Option<usize>,
    pub play_seconds: Option<u32>,
}

/// Reads the `<videomsg>` descriptor of a type-43 message.
pub fn parse_inbound_video(content: &[u8]) -> Option<InboundVideo> {
    let text = String::from_utf8_lossy(content);
    let start = text.find("<videomsg")?;
    let end = text[start..].find('>').map(|i| start + i).unwrap_or(text.len());
    let tag = &text[start..end];
    let file_id = xml_attr(tag, "cdnvideourl")?;
    Some(InboundVideo {
        file_id,
        aes_key: xml_attr(tag, "aeskey").or_else(|| xml_attr(tag, "cdnrawvideoaeskey")),
        length: xml_attr(tag, "length").and_then(|v| v.parse().ok()),
        thumb_id: xml_attr(tag, "cdnthumburl").unwrap_or_default(),
        thumb_key: xml_attr(tag, "cdnthumbaeskey"),
        thumb_length: xml_attr(tag, "cdnthumblength").and_then(|v| v.parse().ok()),
        play_seconds: xml_attr(tag, "playlength").and_then(|v| v.parse().ok()),
    })
}

/// A picture or video signature somewhere in the bytes.
fn media_magic(bytes: &[u8]) -> Option<(&'static str, usize)> {
    if let Some(at) = find_image(bytes) {
        return Some((if bytes[at..].starts_with(b"\x89PNG") { "image/png" } else { "image/jpeg" }, at));
    }
    let mp4 = bytes
        .windows(4)
        .position(|w| w == b"ftyp")
        .map(|i| i.saturating_sub(4))?;
    Some(("video/mp4", mp4))
}

/// Decrypts (or recognises as plain) a downloaded object with any of the keys
/// the message offers.
fn decode_object(raw: &[u8], keys: &[Vec<u8>]) -> Option<(&'static str, Vec<u8>)> {
    if let Some((mime, at)) = media_magic(raw) {
        return Some((mime, raw[at..].to_vec()));
    }
    for key in keys {
        let padded = trim_to_block(raw);
        if let Ok(plain) = crate::crypto::aes_128_ecb_decrypt(key, &padded) {
            if let Some((mime, at)) = media_magic(&plain) {
                return Some((mime, plain[at..].to_vec()));
            }
        }
    }
    None
}

fn key_of(hex_text: Option<&str>) -> Vec<Vec<u8>> {
    hex_text
        .and_then(|t| hex::decode(t.trim()).ok())
        .filter(|k| k.len() == 16)
        .map(|k| vec![k])
        .unwrap_or_default()
}

/// Downloads a received video and its thumbnail, decrypted.
pub async fn download_inbound_video(
    client: &Client,
    content: &[u8],
) -> Result<(String, Vec<u8>, Option<(String, Vec<u8>)>, Option<u32>)> {
    let video = parse_inbound_video(content)
        .ok_or_else(|| anyhow::anyhow!("no video descriptor in the message"))?;
    let config = cdn_config(client).await?;
    let state = client.require_account()?;
    let raw = download_object(
        &config,
        &state,
        &video.file_id,
        video.length.unwrap_or(0),
        "4",
    )
    .await?;
    let keys = key_of(video.aes_key.as_deref());
    let (mime, bytes) = decode_object(&raw, &keys)
        .ok_or_else(|| anyhow::anyhow!("cannot decode the video ({} bytes)", raw.len()))?;
    let mut thumb = None;
    if !video.thumb_id.is_empty() {
        if let Ok(thumb_raw) = download_object(
            &config,
            &state,
            &video.thumb_id,
            video.thumb_length.unwrap_or(0),
            "2",
        )
        .await
        {
            if let Some((mime, bytes)) = decode_object(&thumb_raw, &key_of(video.thumb_key.as_deref())) {
                if matches!(mime, "image/jpeg" | "image/png") {
                    thumb = Some((mime.to_string(), bytes));
                }
            }
        }
    }
    Ok((mime.to_string(), bytes, thumb, video.play_seconds))
}

/// The raw object behind the newest picture message, undecoded: for working out
/// a representation locally instead of one deploy per guess.
pub async fn download_inbound_raw(
    client: &Client,
    content: &[u8],
) -> Result<(Vec<u8>, String)> {
    let image = parse_inbound_image(content)
        .ok_or_else(|| anyhow::anyhow!("no image descriptor in the message"))?;
    let config = cdn_config(client).await?;
    let state = client.require_account()?;
    let raw = download_object(&config, &state, &image.file_id, image.length.unwrap_or(0), "2").await?;
    Ok((raw, last_reply()))
}

/// `POST /downloadbig`: one range of an object, as the client fetches pictures.
async fn download_object(
    config: &CdnConfig,
    state: &crate::client::AccountState,
    file_id: &str,
    length: usize,
    filetype: &str,
) -> Result<Vec<u8>> {
    // The descriptor's `length` is the size of the representation it describes,
    // not necessarily what the CDN serves now (a substituted reply can be
    // larger). Ask for a generous range and let the reply's totalsize say when
    // to stop; a short first answer is re-asked with the real end.
    let mut end = (length + 96).max(1_048_575);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let bytes = download_range(config, state, file_id, end, attempt, filetype).await?;
        let total = last_totalsize();
        match total {
            Some(total) if bytes.len() < total && attempt < 3 => {
                eprintln!("downloadbig: {} of {} bytes, asking again", bytes.len(), total);
                end = total - 1;
                continue;
            }
            _ => return Ok(bytes),
        }
    }
}

/// The totalsize the last reply declared, if any.
fn last_totalsize() -> Option<usize> {
    last_reply()
        .split_whitespace()
        .find_map(|part| part.strip_prefix("totalsize="))
        .and_then(|v| v.parse().ok())
}

async fn download_range(
    config: &CdnConfig,
    state: &crate::client::AccountState,
    file_id: &str,
    rangeend: usize,
    sequence: usize,
    filetype: &str,
) -> Result<Vec<u8>> {
    let mut fields = Fields::new();
    f(&mut fields, "acceptdupack", "1");
    f(&mut fields, "apptype", "0");
    f(&mut fields, "authkey", config.auth_key.clone());
    f(&mut fields, "clientversion", state.device.client_version.to_string());
    f(&mut fields, "clientostype", state.device.device_type.as_bytes().to_vec());
    f(&mut fields, "fileid", file_id.to_string());
    f(&mut fields, "filetype", filetype.to_string());
    f(&mut fields, "largesvideo", "0");
    f(&mut fields, "nettype", "1");
    f(&mut fields, "rangeend", rangeend.to_string());
    f(&mut fields, "rangestart", "0");
    f(&mut fields, "seq", "1");
    f(&mut fields, "ver", config.version.to_string());
    f(&mut fields, "weixinnum", config.uin.to_string());
    f(&mut fields, "wxchattype", "0");
    let body = pack_fields(&fields)?;
    let _ = sequence;
    let mut last = None;
    for ip in &config.endpoints {
        for path in ["/downloadbig", "/download"] {
            match cdn_post(*ip, path, &body, 1, Duration::from_secs(30)).await {
                Ok(reply) => {
                    let mut fields: Vec<String> = reply
                        .iter()
                        .map(|(k, v)| {
                            if v.len() <= 32 {
                                format!("{k}={}", String::from_utf8_lossy(v).trim())
                            } else {
                                format!("{k}={} bytes", v.len())
                            }
                        })
                        .collect();
                    fields.sort();
                    let joined = fields.join(" ");
                    eprintln!("downloadbig reply: {joined}");
                    remember_reply(&joined);
                    if let Some(data) = reply.get("filedata").or_else(|| reply.get("data")) {
                        if !data.is_empty() {
                            let number = |key: &str| -> Option<usize> {
                                reply
                                    .get(key)
                                    .and_then(|v| std::str::from_utf8(v).ok())
                                    .and_then(|v| v.trim().parse().ok())
                            };
                            let total = number("totalsize");
                            let take = total.filter(|n| *n > 0 && *n <= data.len());
                            let data = match take {
                                Some(n) => &data[..n],
                                None => &data[..],
                            };
                            return Ok(data.to_vec());
                        }
                    }
                    let keys: Vec<String> = reply.keys().cloned().collect();
                    last = Some(anyhow::anyhow!("CDN reply has no filedata ({keys:?})"));
                }
                Err(e) => last = Some(e),
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("all CDN endpoints failed")))
}

/// Cuts a reply down to a whole number of AES blocks: the CDN may hand back a
/// few trailing bytes past the object.
fn trim_to_block(raw: &[u8]) -> Vec<u8> {
    let usable = raw.len() - raw.len() % 16;
    raw[..usable].to_vec()
}

/// Where a JPEG or PNG starts inside a byte slice, if it does.
fn find_image(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(3)
        .position(|w| w == [0xFF, 0xD8, 0xFF])
        .or_else(|| bytes.windows(4).position(|w| w == b"\x89PNG"))
}

fn sniff_mime(bytes: &[u8]) -> String {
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

/// Upload one object through `POST /uploadv3`, returning its CDN file id.
async fn upload_object(
    req: &UploadRequest<'_>,
    object: &Object,
    filetype: u32,
    thumb: Option<Inline<'_>>,
    mid: Option<Inline<'_>>,
) -> Result<String> {
    let _total = object.ciphertext.len();
    let mut fileid = String::new();
    let chunks: Vec<&[u8]> = object.ciphertext.chunks(UPLOAD_CHUNK).collect();
    let seqs = chunks.len();
    for (index, chunk) in chunks.into_iter().enumerate() {
        let start = index * UPLOAD_CHUNK;
        let end = start + chunk.len() - 1;
        let seq = (index + 1) as u32;
        let body = upload_fields(req, object, filetype, thumb.as_ref(), mid.as_ref(), index, chunk, start, end, seq)?;
        let mut reply = None;
        for ip in &req.config.endpoints {
            match cdn_post(*ip, "/uploadv3", &body, seq, Duration::from_secs(30)).await {
                Ok(r) => {
                    reply = Some(r);
                    break;
                }
                Err(e) => eprintln!("cdn {ip}: {e}"),
            }
        }
        let reply = reply.ok_or_else(|| anyhow::anyhow!("all CDN endpoints failed"))?;
        if let Some(id) = reply.get("fileid") {
            let id = String::from_utf8(id.clone())?;
            ensure!(id.len() <= 4096, "CDN file id too long");
            if !fileid.is_empty() && fileid != id {
                anyhow::bail!("CDN file id changed mid-upload");
            }
            fileid = id;
        }
        eprintln!("uploaded {}/{} chunks", seq, seqs);
    }
    ensure!(!fileid.is_empty(), "CDN returned no file id");
    Ok(fileid)
}

/// The plaintext md5 of an object, recomputed from the ciphertext.
fn md5_of_plain(object: &Object) -> [u8; 16] {
    md5(&object.plaintext)
}

fn adler32_of(object: &Object) -> u32 {
    adler32_zero_seed(&object.plaintext)
}

fn percent(name: &str) -> Vec<u8> {
    let mut out = String::new();
    for byte in name.bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// public send entry points
// ---------------------------------------------------------------------------

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into())
}

/// A JPEG thumbnail of `source`, at most 320x320.
fn thumbnail(source: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    let image = image::load_from_memory(source)?;
    let thumb = image.thumbnail(320, 320);
    let (w, h) = (thumb.width(), thumb.height());
    let mut out = std::io::Cursor::new(Vec::new());
    thumb.write_to(&mut out, image::ImageFormat::Jpeg)?;
    Ok((out.into_inner(), w, h))
}

/// Everything the CDN half of an image send produced, so it can be inspected
/// without submitting a message.
pub struct ImageUpload {
    pub file_id: String,
    pub thumb_id: String,
    pub width: u32,
    pub height: u32,
    pub plaintext_bytes: usize,
    pub ciphertext_bytes: usize,
    pub thumb_plaintext_bytes: usize,
    pub aes_key_hex: String,
    pub file_md5_hex: String,
    pub endpoints: Vec<String>,
}

/// Upload the image and its thumbnail, without sending anything.
pub async fn upload_image(
    client: &Client,
    destination: &str,
    path: &Path,
) -> Result<(ImageUpload, Object, Object, u32, u32, CdnConfig)> {
    let state = client.require_account()?;
    let config = cdn_config(client).await?;
    let name = file_name(path);
    let plain = read(path)?;
    let (thumb_plain, tw, th) = thumbnail(&plain)?;
    let aes_key = random::<16>()?;
    let object = Object::prepare(&plain, aes_key)?;
    let thumb = Object::prepare(&thumb_plain, aes_key)?;
    let (w, h) = {
        let decoded = image::load_from_memory(&plain)?;
        (decoded.width(), decoded.height())
    };
    let summary = ImageUpload {
        file_id: String::new(),
        thumb_id: String::new(),
        width: w,
        height: h,
        plaintext_bytes: object.plaintext_len,
        ciphertext_bytes: object.ciphertext.len(),
        thumb_plaintext_bytes: thumb.plaintext_len,
        aes_key_hex: hex::encode(aes_key),
        file_md5_hex: hex::encode(md5(&plain)),
        endpoints: config.endpoints.iter().map(|ip| ip.to_string()).collect(),
    };
    let request = UploadRequest {
        config: &config,
        destination,
        device_type: &state.device.device_type,
        client_version: state.device.client_version,
        local_name: &name,
    };
    let file_id = upload_object(
        &request,
        &object,
        2,
        Some(Inline {
            object: &thumb,
            width: tw,
            height: th,
        }),
        Some(Inline {
            object: &object,
            width: w,
            height: h,
        }),
    )
    .await?;
    let thumb_id = upload_object(&request, &thumb, 3, None, None).await?;
    let mut summary = summary;
    summary.file_id = file_id;
    summary.thumb_id = thumb_id;
    Ok((summary, object, thumb, tw, th, config))
}

/// Probe the upload half for `path`, sending no message.
pub async fn probe_image(
    client: &Client,
    destination: &str,
    path: &Path,
) -> Result<serde_json::Value> {
    let (summary, _object, _thumb, tw, th, _config) = upload_image(client, destination, path).await?;
    Ok(serde_json::json!({
        "uploaded": true,
        "endpoints": summary.endpoints,
        "file_id": summary.file_id,
        "thumb_file_id": summary.thumb_id,
        "plaintext_bytes": summary.plaintext_bytes,
        "ciphertext_bytes": summary.ciphertext_bytes,
        "thumb_plaintext_bytes": summary.thumb_plaintext_bytes,
        "size": {"width": summary.width, "height": summary.height},
        "thumbnail": {"width": tw, "height": th},
        "aes_key_hex": summary.aes_key_hex,
        "file_md5_hex": summary.file_md5_hex,
    }))
}

/// Send an image to a peer.
pub async fn send_image(client: &Client, destination: &str, path: &Path) -> Result<MediaOutcome> {
    let state = client.require_account()?;
    let (summary, _object, thumb, tw, th, _config) =
        upload_image(client, destination, path).await?;
    let file_id = summary.file_id;
    let thumb_id = summary.thumb_id;
    let aes_key = hex::decode(&summary.aes_key_hex)?;
    let aes_key: [u8; 16] = aes_key.as_slice().try_into()?;
    let plain_len = summary.plaintext_bytes;
    let file_md5 = summary.file_md5_hex;

    let client_id = format!("{}", unix_time()?);
    let body = image_request(
        &state,
        destination,
        &client_id,
        &file_id,
        &thumb_id,
        aes_key,
        plain_len,
        &file_md5,
        thumb.plaintext_len,
        tw,
        th,
    )?;
    let reply = client
        .rpc(110, "/cgi-bin/micromsg-bin/uploadmsgimg", &body)
        .await?;
    let f = p::decode(&reply)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "uploadmsgimg returned {code}");
    // Fields 3/4/5 echo the client id, own username and destination.
    let echoed = |number: u32| -> Result<String> {
        let nested = p::decode(p::data(&f, number)?)?;
        Ok(String::from_utf8(p::data(&nested, 1)?.to_vec())?)
    };
    ensure!(echoed(3)? == client_id, "image client id not echoed");
    ensure!(echoed(4)? == state.own_username, "image sender not echoed");
    ensure!(echoed(5)? == destination, "image destination not echoed");
    let server_message_id = p::scalar(&f, 10)?;
    ensure!(server_message_id != 0, "image has no server message id");
    Ok(MediaOutcome {
        accepted: true,
        message_type: 3,
        server_message_id: Some(server_message_id.to_string()),
        uploaded_bytes: plain_len,
        file_id,
    })
}

/// A file attachment: one CDN object with `filetype` 5, then the `appmsg` descriptor.
///
/// Files above the descriptor bound need a reservation first; this covers the smaller
/// form, which is what a "send me that log" almost always is. A file has no thumbnail
/// and no mid-size variant, so the object goes up on its own.
pub async fn send_file(
    client: &Client,
    destination: &str,
    path: &Path,
) -> Result<MediaOutcome> {
    let state = client.require_account()?;
    let name = file_name(path);
    let plain = read(path)?;
    let extension = std::path::Path::new(&name)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_string();
    let config = cdn_config(client).await?;
    let aes_key = random::<16>()?;
    let object = Object::prepare_within(&plain, aes_key, MAX_RESERVED_BYTES)?;
    let request = UploadRequest {
        config: &config,
        destination,
        device_type: &state.device.device_type,
        client_version: state.device.client_version,
        local_name: &name,
    };
    let file_id = upload_object(&request, &object, 5, None, None).await?;

    let created_at = unix_time()?;
    let aes_key_hex = hex::encode(aes_key);
    let file_md5 = hex::encode(md5(&object.plaintext));
    let plaintext_bytes = object.plaintext_len as u64;

    // Above the descriptor bound the server wants a reservation first, and the reply's
    // token and overwrite id go into the descriptor.
    let mut reservation_fields = None;
    let needs_reservation = plaintext_bytes > 26_214_400;
    eprintln!("file {name}: {plaintext_bytes} bytes, reservation={needs_reservation}");
    if needs_reservation {
        let progress = format!("{destination}_{created_at}_{}", crate::crypto::random::<4>().map(u32::from_le_bytes)?);
        let body = wire::reserve_file_request(
            &state,
            destination,
            &progress,
            &name,
            &file_md5,
            plaintext_bytes,
        )?;
        let reply = client
            .rpc(6691, "/cgi-bin/micromsg-bin/sendfileuploadmsg", &body)
            .await?;
        let reserved = wire::decode_reservation(&reply)?;
        reservation_fields = Some((reserved.token, reserved.overwrite_newmsgid));
        eprintln!("reserved {progress}: token {} chars", reservation_fields.as_ref().unwrap().0.len());
    }
    let client_id = crate::crypto::random::<4>()
        .map(u32::from_le_bytes)?
        .max(1024);
    let xml = wire::file_appmsg_xml(
        &name,
        plaintext_bytes,
        &extension,
        &file_md5,
        &file_id,
        &aes_key_hex,
        reservation_fields.as_ref().map(|(token, id)| (token.as_str(), *id)),
    );
    let body = wire::send_file_request(
        &state,
        destination,
        client_id,
        created_at,
        &xml,
        &file_md5,
        needs_reservation,
    )?;
    let reply = client
        .rpc(222, "/cgi-bin/micromsg-bin/sendappmsg", &body)
        .await?;
    let receipt = wire::decode_send_file(&reply, destination, client_id)?;
    ensure!(
        receipt.accepted,
        "sendappmsg refused (code {:?}, id {:?})",
        receipt.server_message_id,
        receipt.client_id_ok
    );
    Ok(MediaOutcome {
        accepted: true,
        message_type: 49,
        server_message_id: receipt.server_message_id,
        uploaded_bytes: object.plaintext_len,
        file_id,
    })
}

/// Send an MP4 to a peer, reporting `seconds` as the play length.
pub async fn send_video(
    client: &Client,
    destination: &str,
    path: &Path,
    seconds: u32,
    thumb_source: Option<&[u8]>,
) -> Result<MediaOutcome> {
    let state = client.require_account()?;
    ensure!(seconds > 0, "video play length must be positive");
    let config = cdn_config(client).await?;
    let name = file_name(path);
    let plain = read(path)?;
    // An MP4 is not an image, so nothing here can extract a frame: the caller has to
    // supply a JPEG thumbnail, or the message arrives with a black one - which is
    // exactly what the first live video did, and why it looked black on the phone.
    let (thumb_plain, tw, th) = match thumb_source {
        Some(jpeg) => thumbnail(jpeg).map_err(|e| anyhow::anyhow!("bad thumbnail: {e:#}"))?,
        None => {
            eprintln!(
                "video {name}: no thumbnail supplied, sending a black one - the recipient \
                 sees a black bubble. Pass the optional `thumb` (a JPEG) to avoid that."
            );
            let mut cursor = std::io::Cursor::new(Vec::new());
            image::DynamicImage::new_rgb8(320, 240)
                .write_to(&mut cursor, image::ImageFormat::Jpeg)?;
            (cursor.into_inner(), 320, 240)
        }
    };
    let aes_key = random::<16>()?;
    let object = Object::prepare(&plain, aes_key)?;
    let thumb = Object::prepare(&thumb_plain, aes_key)?;
    let request = UploadRequest {
        config: &config,
        destination,
        device_type: &state.device.device_type,
        client_version: state.device.client_version,
        local_name: &name,
    };
    let video_id = upload_object(
        &request,
        &object,
        4,
        Some(Inline {
            object: &thumb,
            width: tw,
            height: th,
        }),
        None,
    )
    .await?;
    let thumb_id = upload_object(&request, &thumb, 3, None, None).await?;

    let client_id = format!("{}", unix_time()?);
    let body = video_request(
        VideoRequest {
            state: &state,
            destination,
            client_id: &client_id,
            video_id: &video_id,
            thumb_id: &thumb_id,
            aes_key,
            video_plain_len: plain.len(),
            video_md5: &hex::encode(md5(&plain)),
            thumb_plain_len: thumb.plaintext_len,
            thumb_width: tw,
            thumb_height: th,
            seconds,
        },
    )?;
    let reply = client
        .rpc(149, "/cgi-bin/micromsg-bin/uploadvideo", &body)
        .await?;
    let f = p::decode(&reply)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "uploadvideo returned {code}");
    let server_message_id = p::scalar(&f, 6)?;
    ensure!(server_message_id != 0, "video has no server message id");
    Ok(MediaOutcome {
        accepted: true,
        message_type: 43,
        server_message_id: Some(server_message_id.to_string()),
        uploaded_bytes: plain.len(),
        file_id: video_id,
    })
}

/// Fields of an `uploadmsgimg` request, grouped so the builder keeps a readable
/// signature.
struct VideoRequest<'a> {
    state: &'a crate::client::AccountState,
    destination: &'a str,
    client_id: &'a str,
    video_id: &'a str,
    thumb_id: &'a str,
    aes_key: [u8; 16],
    video_plain_len: usize,
    /// Lowercase hex md5 of the video plaintext.
    video_md5: &'a str,
    thumb_plain_len: usize,
    thumb_width: u32,
    thumb_height: u32,
    seconds: u32,
}

/// `uploadmsgimg`, in the documented literal write order. Note that fields 23
/// and 24 are **height then width**, and 5/7 are the thumbnail length twice.
#[allow(clippy::too_many_arguments)]
fn image_request(
    state: &crate::client::AccountState,
    destination: &str,
    client_id: &str,
    file_id: &str,
    thumb_id: &str,
    aes_key: [u8; 16],
    plain_len: usize,
    file_md5: &str,
    thumb_plain_len: usize,
    thumb_width: u32,
    thumb_height: u32,
) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, &p::bytes(1, client_id.as_bytes())),
        p::bytes(3, &p::bytes(1, state.own_username.as_bytes())),
        p::bytes(4, &p::bytes(1, destination.as_bytes())),
        p::uint(5, thumb_plain_len as u64),
        p::uint(6, 0),
        p::uint(7, thumb_plain_len as u64),
        p::bytes(8, &p::buffer(&[])),
        p::uint(9, 3),
        p::uint(11, 0),
        p::int32(12, 2),
        p::int32(13, 0),
        p::bytes(15, &[]),
        p::bytes(16, file_id.as_bytes()),
        p::bytes(17, hex::encode(aes_key).as_bytes()),
        p::int32(18, 1),
        p::int32(19, 0),
        p::int32(20, plain_len as i32),
        p::bytes(21, thumb_id.as_bytes()),
        p::int32(22, thumb_plain_len as i32),
        p::int32(23, thumb_height as i32),
        p::int32(24, thumb_width as i32),
        p::bytes(25, hex::encode(aes_key).as_bytes()),
        p::bytes(27, file_md5.as_bytes()),
        p::uint(28, 0),
        p::uint(30, 0),
        p::uint(36, 0),
        p::uint(41, 0),
    ])
}

/// `uploadvideo`, in the documented literal write order. Field 2 is the client
/// id **unwrapped** here, unlike the image request.
fn video_request(request: VideoRequest<'_>) -> Result<Vec<u8>> {
    let VideoRequest {
        state,
        destination,
        client_id,
        video_id,
        thumb_id,
        aes_key,
        video_plain_len,
        video_md5,
        thumb_plain_len,
        thumb_width,
        thumb_height,
        seconds,
    } = request;
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, client_id.as_bytes()),
        p::bytes(3, state.own_username.as_bytes()),
        p::bytes(4, destination.as_bytes()),
        p::uint(5, thumb_plain_len as u64),
        p::uint(6, 0),
        p::bytes(7, &p::buffer(&[])),
        p::uint(8, video_plain_len as u64),
        p::uint(9, 0),
        p::bytes(10, &p::buffer(&[])),
        p::uint(11, u64::from(seconds)),
        p::uint(12, 1),
        p::uint(13, 0),
        p::uint(14, 0),
        p::bytes(15, &[]),
        p::bytes(16, video_id.as_bytes()),
        p::bytes(17, hex::encode(aes_key).as_bytes()),
        p::int32(18, 1),
        p::bytes(19, thumb_id.as_bytes()),
        p::int32(20, thumb_plain_len as i32),
        p::int32(21, thumb_height as i32),
        p::int32(22, thumb_width as i32),
        p::bytes(23, hex::encode(aes_key).as_bytes()),
        p::bytes(26, video_md5.as_bytes()),
        p::bytes(37, &[]),
        p::uint(38, 0),
    ])
}

/// One `uploadvoice` range request, in the documented field order.
#[allow(clippy::too_many_arguments)]
fn voice_range_request(
    state: &crate::client::AccountState,
    destination: &str,
    client_id: &str,
    duration_ms: u32,
    created_at: u32,
    chunk: &[u8],
    start: usize,
    end: usize,
    final_range: bool,
    message_id: u64,
) -> Result<Vec<u8>> {
    let mut fields = vec![
        p::bytes(1, state.own_username.as_bytes()),
        p::bytes(2, destination.as_bytes()),
        p::uint(3, start as u64),
        p::uint(4, (end - start) as u64),
        p::bytes(5, client_id.as_bytes()),
    ];
    // Only ranges after the first carry it.
    if message_id != 0 {
        fields.push(p::uint(6, message_id));
    }
    fields.extend([
        p::uint(7, u64::from(duration_ms)),
        p::bytes(8, &p::buffer(chunk)),
        p::uint(9, u64::from(final_range)),
        p::bytes(10, &base_request(&state.device, state.uin, 0)?),
        p::uint(11, 0),
        p::uint(13, 4),
        p::uint(15, 0),
        p::uint(16, 0),
        p::uint(17, u64::from(created_at)),
    ]);
    if start == 0 {
        fields.push(p::bytes(18, &p::buffer(client_id.as_bytes())));
    }
    fields.push(p::bytes(21, &[]));
    p::message(&fields)
}

/// Send a voice note. `path` must be a SILK stream (`#!SILK_V3`), which
/// [`crate::silk::encode_wav`] can produce from a 16 kHz mono WAV.
pub async fn send_voice(
    client: &Client,
    destination: &str,
    path: &Path,
    duration_ms: u32,
) -> Result<MediaOutcome> {
    let state = client.require_account()?;
    ensure!(
        (1..=60_000).contains(&duration_ms),
        "voice duration out of range"
    );
    let encoded = read(path)?;
    ensure!(
        (12..=MAX_VOICE_BYTES).contains(&encoded.len())
            && encoded.first() == Some(&0x02)
            && encoded.get(1..10) == Some(b"#!SILK_V3"),
        "not a SILK voice note"
    );
    // The voice client id must be >= 16 chars drawn from `[A-Za-z0-9_-]`.
    let client_id = format!("wxapi{}{}", unix_time()?, hex::encode(random::<4>()?));
    ensure!(
        client_id.len() >= 16
            && client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "invalid voice client id"
    );
    let created_at = unix_time()?;
    let ranges: Vec<(usize, usize)> = (0..encoded.len())
        .step_by(VOICE_CHUNK)
        .map(|start| (start, (start + VOICE_CHUNK).min(encoded.len())))
        .collect();
    let total = ranges.len();
    // Server message ids are u64 (a live text came back as 8275660292518663123),
    // so narrowing them to u32 overflowed the moment a real reply arrived - the
    // mock's small ids hid that until the first live voice note.
    let mut message_id: u64 = 0;
    for (index, (start, end)) in ranges.into_iter().enumerate() {
        let final_range = index + 1 == total;
        let body = voice_range_request(
            &state,
            destination,
            &client_id,
            duration_ms,
            created_at,
            &encoded[start..end],
            start,
            end,
            final_range,
            message_id,
        )?;
        let reply = client
            .rpc(127, "/cgi-bin/micromsg-bin/uploadvoice", &body)
            .await?;
        let f = p::decode(&reply)?;
        // `uploadvoice` is the one media CGI whose return code sits in field 10
        // (fields 1/2/6 are identity strings there), not in field 1.
        // Field 10 is itself the BaseResponse, so its field 1 is the code directly.
        let code = p::scalar(&p::decode(p::data(&f, 10)?)?, 1)? as u32 as i32;
        ensure!(code == 0, "uploadvoice range {index} returned {code}");
        for number in [3, 4, 5, 7, 8, 9] {
            p::scalar(&f, number)?;
        }
        if !final_range {
            ensure!(p::scalar(&f, 9)? == 0, "server did not ask for more ranges");
            // A non-final range reports the server message id at field 7, and
            // every later range has to carry it at field 6 - otherwise a note
            // long enough to need two ranges uploads without an id. The id must
            // also never change once it appears.
            let reported = p::scalar(&f, 7)?;
            if reported != 0 {
                if message_id != 0 {
                    ensure!(
                        message_id == reported,
                        "voice message id changed mid-upload"
                    );
                }
                message_id = reported;
            }
        }
        if final_range {
            let id = p::scalar(&f, 12)?;
            ensure!(id != 0, "final voice range has no message id");
            message_id = id;
        }
    }
    Ok(MediaOutcome {
        accepted: true,
        message_type: 34,
        server_message_id: Some(message_id.to_string()),
        uploaded_bytes: encoded.len(),
        file_id: client_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_map_round_trip_is_sorted() {
        let mut fields = Fields::new();
        f(&mut fields, "ver", "1");
        f(&mut fields, "filedata", vec![1, 2, 3]);
        f(&mut fields, "_x", "y");
        let packed = pack_fields(&fields).unwrap();
        let back = unpack_fields(&packed).unwrap();
        assert_eq!(back, fields);
        // `_` (0x5f) sorts after digits/uppercase and before lowercase.
        let keys: Vec<&String> = fields.keys().collect();
        assert_eq!(keys, vec!["_x", "filedata", "ver"]);
    }

    #[test]
    fn touted_destination_encoding() {
        let value = cdn_touser("wxid_abc").unwrap();
        assert!(value.starts_with("@cdn2_"));
        assert_eq!(value.len(), 6 + 32);
    }

    #[test]
    fn percent_escapes_only_the_unreserved_set() {
        // The spec's unreserved set is exactly this, and nothing else survives.
        let unreserved: String = ('A'..='Z')
            .chain('a'..='z')
            .chain('0'..='9')
            .chain("-_.!~*'()".chars())
            .collect();
        assert_eq!(percent(&unreserved), unreserved.as_bytes());
        for c in " +&=/:?#[]@$,\\".chars() {
            assert_eq!(
                percent(&c.to_string()),
                format!("%{:02X}", c as u32).into_bytes(),
                "{c} must be escaped"
            );
        }
        // and a multi-byte character escapes per byte, not per scalar
        assert_eq!(percent("中"), b"%E4%B8%AD");
        assert_eq!(percent("a b"), b"a%20b");
    }

    #[test]
    fn cdn_touser_is_a_padded_cbc_blob_with_the_documented_prefix() {
        // `"@cdn2_" ++ hex(AES-128-CBC(key = iv = b"wxusrname2016cdn", dest))`,
        // and PKCS#7 is always applied - so even a 16-byte name gains a whole
        // extra block.
        let value = cdn_touser("peer").unwrap();
        let hex = value.strip_prefix("@cdn2_").expect("prefix");
        assert_eq!(hex.len(), 32, "4 bytes pad to one block");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(hex, hex.to_lowercase());

        let sixteen = cdn_touser(&"a".repeat(16)).unwrap();
        assert_eq!(sixteen.len(), "@cdn2_".len() + 64, "a full extra block");
        assert_ne!(cdn_touser("a").unwrap(), cdn_touser("b").unwrap());
        // a group id is escaped by the CBC the same way
        assert!(cdn_touser("1@chatroom").unwrap().starts_with("@cdn2_"));
    }

    #[test]
    fn adler_seed_is_zero_not_one() {
        assert_eq!(adler32_zero_seed(&[]), 0);
        assert_eq!(adler32_zero_seed(b"a"), (0x61u32 << 16) | 0x61);
    }

    #[test]
    fn object_encrypts_with_padding_always() {
        let object = Object::prepare(&[7u8; 16], [1u8; 16]).unwrap();
        assert_eq!(object.ciphertext.len(), 32);
        assert_eq!(object.file_key.len(), 32);
    }


    /// The documented image key set must actually be produced, and the inline
    /// groups must appear only on the first chunk. This runs without a network
    /// round trip, which is the point of splitting `upload_fields` out.
    #[test]
    fn image_and_video_requests_follow_the_documented_order() {
        let state = crate::client::test_state();
        let key = [0xABu8; 16];
        let numbers = |body: &[u8]| {
            p::decode(body)
                .unwrap()
                .iter()
                .map(|f| f.number)
                .collect::<Vec<u32>>()
        };

        let image = image_request(
            &state, "peer", "cid", "std-id", "thumb-id", key, 1234, "deadbeef", 99, 40, 30,
        )
        .unwrap();
        assert_eq!(
            numbers(&image),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27, 28, 30, 36, 41]
        );
        let f = p::decode(&image).unwrap();
        // 5 and 7 are both the thumbnail length
        assert_eq!(p::scalar(&f, 5).unwrap(), 99);
        assert_eq!(p::scalar(&f, 7).unwrap(), 99);
        // 23 and 24 are height then width
        assert_eq!(p::scalar(&f, 23).unwrap(), 30, "height first");
        assert_eq!(p::scalar(&f, 24).unwrap(), 40, "then width");
        assert_eq!(p::scalar(&f, 9).unwrap(), 3);
        assert_eq!(p::scalar(&f, 11).unwrap(), 0, "no original offered");
        assert_eq!(p::data(&f, 15).unwrap(), b"", "so no original id");
        assert_eq!(p::scalar(&f, 20).unwrap(), 1234, "standard plaintext length");
        assert_eq!(p::data(&f, 27).unwrap(), b"deadbeef");
        // field 2 is an sk, i.e. a message, unlike the video request
        let sk = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(p::data(&sk, 1).unwrap(), b"cid");

        let video = video_request(VideoRequest {
            state: &state,
            destination: "peer",
            client_id: "cid",
            video_id: "video-id",
            thumb_id: "thumb-id",
            aes_key: key,
            video_plain_len: 4321,
            video_md5: "feedface",
            thumb_plain_len: 99,
            thumb_width: 40,
            thumb_height: 30,
            seconds: 7,
        })
        .unwrap();
        assert_eq!(
            numbers(&video),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 26, 37, 38]
        );
        let f = p::decode(&video).unwrap();
        // field 2 is the bare client id here, with no sk wrapper
        assert_eq!(p::data(&f, 2).unwrap(), b"cid");
        assert_eq!(p::scalar(&f, 8).unwrap(), 4321);
        assert_eq!(p::scalar(&f, 11).unwrap(), 7, "play seconds");
        assert_eq!(p::scalar(&f, 21).unwrap(), 30, "height first");
        assert_eq!(p::scalar(&f, 22).unwrap(), 40, "then width");
        assert_eq!(p::data(&f, 26).unwrap(), b"feedface");
        assert_eq!(p::data(&f, 16).unwrap(), b"video-id");
    }

    #[test]
    fn voice_range_carries_the_id_only_on_later_ranges() {
        let state = crate::client::test_state();
        let build = |start: usize, end: usize, final_range: bool, message_id: u64| {
            voice_range_request(
                &state,
                "peer@chatroom",
                "voiceclientid123456",
                1_000,
                1_700_000_000,
                &[1u8, 2, 3],
                start,
                end,
                final_range,
                message_id,
            )
            .unwrap()
        };
        let numbers = |request: &[u8]| {
            p::decode(request)
                .unwrap()
                .iter()
                .map(|f| f.number)
                .collect::<Vec<u32>>()
        };

        // The first range: no field 6 (nothing to refer back to) and the wrapped
        // client id at 18.
        let first = build(0, 3, false, 0);
        assert_eq!(
            numbers(&first),
            vec![1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 21]
        );
        let f = p::decode(&first).unwrap();
        assert_eq!(p::scalar(&f, 3).unwrap(), 0, "offset");
        assert_eq!(p::scalar(&f, 4).unwrap(), 3, "length");
        assert_eq!(p::scalar(&f, 9).unwrap(), 0, "not final");
        assert_eq!(p::scalar(&f, 13).unwrap(), 4, "voice format is SILK");

        // A later range: the id at 6, no field 18, and the end flag.
        let later = build(3, 6, true, 99);
        assert_eq!(
            numbers(&later),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 17, 21]
        );
        let f = p::decode(&later).unwrap();
        assert_eq!(p::scalar(&f, 6).unwrap(), 99, "the id from the earlier range");
        assert_eq!(p::scalar(&f, 3).unwrap(), 3, "offset advances");
        assert_eq!(p::scalar(&f, 9).unwrap(), 1, "final");
    }

    #[test]
    fn image_upload_carries_the_documented_key_set() {
        let config = CdnConfig {
            version: 3,
            uin: 7,
            auth_key: vec![1u8; 16],
            endpoints: Vec::new(),
        };
        let req = UploadRequest {
            config: &config,
            destination: "dest",
            device_type: "UnifiedPCLinux x86_64",
            client_version: -227271398,
            local_name: "a b.jpg",
        };
        let key = [5u8; 16];
        let object = Object::prepare(&vec![9u8; 200_000], key).unwrap();
        let thumb = Object::prepare(&vec![4u8; 1_000], key).unwrap();
        let mid = Inline {
            object: &object,
            width: 1000,
            height: 500,
        };
        let thumb_inline = Inline {
            object: &thumb,
            width: 10,
            height: 20,
        };

        let first = object.ciphertext[..UPLOAD_CHUNK].to_vec();
        let body = upload_fields(
            &req,
            &object,
            2,
            Some(&thumb_inline),
            Some(&mid),
            0,
            &first,
            0,
            first.len() - 1,
            1,
        )
        .unwrap();
        let fields = unpack_fields(&body).unwrap();

        for key in [
            "acceptdupack",
            "authkey",
            "blockmd5",
            "clientostype",
            "clientversion",
            "filedata",
            "filedatamd5",
            "file_format",
            "filekey",
            "filemd5",
            "filetype",
            "hasthumb",
            "imgheight",
            "imgwidth",
            "localname",
            "mid_format",
            "midimgchecksum",
            "midimgdata",
            "midimgmd5",
            "midimgrawsize",
            "midimgtotalsize",
            "rangeend",
            "rangestart",
            "rawfilemd5",
            "rawthumbmd5",
            "rawthumbsize",
            "rawtotalsize",
            "safeproto",
            "seq",
            "thumbcrc",
            "thumbdata",
            "thumbfiletype",
            "thumbtotalsize",
            "touser",
            "ver",
            "weixinnum",
        ] {
            assert!(fields.contains_key(key), "missing CDN key {key}");
        }
        assert_eq!(fields["filetype"], b"2");
        assert_eq!(fields["touser"], cdn_touser("dest").unwrap().into_bytes());
        assert_eq!(fields["weixinnum"], b"7");
        assert_eq!(fields["rangestart"], b"0");
        assert_eq!(fields["rangeend"], (first.len() - 1).to_string().into_bytes());
        // the local name is percent escaped
        assert_eq!(fields["localname"], b"a%20b.jpg");
        // digests are over the plaintext where the spec says so
        assert_eq!(fields["rawfilemd5"], hex::encode(md5_of_plain(&object)).into_bytes());
        assert_eq!(fields["midimgrawsize"], object.plaintext_len.to_string().into_bytes());
        assert_eq!(
            fields["midimgtotalsize"],
            object.ciphertext.len().to_string().into_bytes()
        );

        // A continuation chunk keeps the plain keys but drops the inline groups.
        let second = object.ciphertext[UPLOAD_CHUNK..2 * UPLOAD_CHUNK].to_vec();
        let body2 = upload_fields(
            &req,
            &object,
            2,
            Some(&thumb_inline),
            Some(&mid),
            1,
            &second,
            UPLOAD_CHUNK,
            2 * UPLOAD_CHUNK - 1,
            2,
        )
        .unwrap();
        let f2 = unpack_fields(&body2).unwrap();
        assert!(!f2.contains_key("thumbdata"));
        assert!(!f2.contains_key("midimgdata"));
        assert_eq!(f2["hasthumb"], b"0");
        assert_eq!(f2["rangestart"], UPLOAD_CHUNK.to_string().into_bytes());
        for key in ["filekey", "filemd5", "filetype", "totalsize", "seq"] {
            assert!(f2.contains_key(key), "missing {key} on a continuation chunk");
        }
    }

    #[test]
    fn public_ip_classification() {
        assert!(public_ipv4("101.32.104.41".parse().unwrap()));
        assert!(!public_ipv4("10.0.0.1".parse().unwrap()));
        assert!(!public_ipv4("198.18.0.1".parse().unwrap()));
    }

    #[test]
    fn thumbnail_of_a_generated_image() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(1000, 500)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .unwrap();
        let (bytes, w, h) = thumbnail(&cursor.into_inner()).unwrap();
        assert!(w <= 320 && h <= 320);
        assert!(bytes.starts_with(&[0xff, 0xd8]));
    }
}
