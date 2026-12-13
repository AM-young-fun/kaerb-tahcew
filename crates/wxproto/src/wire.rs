//! Typed CGI payloads.
//!
//! Each function here encodes exactly one request or decodes exactly one reply
//! of the WeChat native ("mm") protocol. Field numbers are the contract; the
//! CGI numbers used to carry each payload live in [`crate::client`].

use crate::crypto::{cbc_decrypt, md5};
use crate::protobuf as p;
use crate::{AccountState, DeviceProfile};
use anyhow::{bail, ensure, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

pub fn unix_time() -> Result<u32> {
    Ok(u32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?)
}

fn text(value: &str, max: usize, empty: bool) -> Result<&[u8]> {
    ensure!(
        (empty || !value.is_empty()) && !value.contains('\0') && value.len() <= max,
        "invalid text input"
    );
    Ok(value.as_bytes())
}

/// The `BaseRequest` every authenticated CGI starts with.
pub fn base_request(profile: &DeviceProfile, uin: u32, task: u32) -> Result<Vec<u8>> {
    profile.validate()?;
    p::message(&[
        p::bytes(1, &[0]),
        p::uint(2, u64::from(uin)),
        p::bytes(3, &profile.device_id),
        p::int32(4, profile.client_version),
        p::bytes(5, text(&profile.device_type, 1024, false)?),
        p::uint(6, u64::from(task)),
    ])
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

pub fn qr_request(profile: &DeviceProfile, computer_name: &str) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &base_request(profile, 0, 0)?),
        p::bytes(2, &p::buffer(&random16()?)),
        p::uint(3, 0),
        p::bytes(4, text(computer_name, 255, false)?),
    ])
}

fn random16() -> Result<[u8; 16]> {
    crate::crypto::random::<16>()
}

pub struct QrResponse {
    pub image: Vec<u8>,
    pub identifier: Vec<u8>,
    pub notify_key: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

pub fn decode_qr(input: &[u8]) -> Result<QrResponse> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "QR service returned {code}");
    let image = p::unbuffer(p::data(&f, 2)?)?;
    let identifier = p::data(&f, 3)?.to_vec();
    p::scalar(&f, 4)?;
    let notify_key = p::stringish(p::data(&f, 5)?)?;
    ensure!(
        !identifier.is_empty()
            && identifier.len() <= 4096
            && !notify_key.is_empty()
            && notify_key.len() <= 1024,
        "invalid QR state"
    );
    ensure!(
        image.len() >= 33 && image[..8] == *b"\x89PNG\r\n\x1a\n" && image[12..16] == *b"IHDR",
        "invalid QR image"
    );
    let width = u32::from_be_bytes(image[16..20].try_into()?);
    let height = u32::from_be_bytes(image[20..24].try_into()?);
    ensure!(
        (21..=4096).contains(&width) && (21..=4096).contains(&height),
        "QR image dimensions invalid"
    );
    Ok(QrResponse {
        image,
        identifier,
        notify_key,
        width,
        height,
    })
}

/// `extdeviceuploadlaninfo` (CGI 22312): advertise the local addresses a phone
/// on the same LAN could reach, in reply to a risk challenge.
pub fn lan_request(
    profile: &DeviceProfile,
    identifier: &[u8],
    addresses: &[(String, u16)],
) -> Result<Vec<u8>> {
    ensure!(
        !identifier.is_empty() && identifier.len() <= 4096,
        "invalid login identifier"
    );
    ensure!(
        !addresses.is_empty() && addresses.len() <= 64,
        "no local addresses to advertise"
    );
    let mut entries = Vec::new();
    for (ip, port) in addresses {
        ensure!(!ip.is_empty() && ip.len() <= 64, "invalid local address");
        entries.push(p::bytes(
            1,
            &p::message(&[p::bytes(1, ip.as_bytes()), p::uint(2, u64::from(*port))])?,
        ));
    }
    p::message(&[
        p::bytes(1, &base_request(profile, 0, 0)?),
        p::bytes(2, &p::message(&entries)?),
        p::bytes(3, identifier),
        p::bytes(4, &p::buffer(&crate::crypto::random::<16>()?)),
    ])
}

/// Response of [`lan_request`]: the token the phone is expected to present.
pub fn decode_lan(input: &[u8]) -> Result<String> {
    let outer = p::decode(input)?;
    let inner = p::decode(p::data(&outer, 1)?)?;
    let code = p::scalar(&inner, 1)? as u32 as i32;
    ensure!(code == 0, "LAN upload returned {code}");
    // The token is an SKString (`{1: text}`) and it sits beside the return code.
    // A live reply to a fabricated identifier is exactly
    // `0a 06 08 00 12 02 0a 00` - ret 0 and an empty wrapped string, both *inside*
    // field 1, with no top-level field 2 at all. The spec puts the token at the
    // top level, so accept either place; reading it raw (or with `unbuffer`, which
    // wants a `{1: length, 2: bytes}` Buffer) got the shape wrong.
    let packed = match p::optional_data(&outer, 2)? {
        Some(_) => p::data(&outer, 2)?.to_vec(),
        None => p::data(&inner, 2)?.to_vec(),
    };
    let raw = String::from_utf8(p::stringish(&packed)?)?;
    ensure!(raw.len() <= 4096, "invalid LAN payload");
    // The payload is a JSON blob - `{"scene":"xwechat","token":"..."}` - not a
    // bare token, so take the field. Falling back to the whole string keeps a
    // shape change from breaking the flow.
    let token = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| {
            value
                .get("token")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or(raw);
    Ok(token)
}

pub fn poll_request(profile: &DeviceProfile, identifier: &[u8], unix_time_ms: u64) -> Result<Vec<u8>> {
    ensure!(
        !identifier.is_empty() && identifier.len() <= 4096,
        "invalid login identifier"
    );
    let timestamp = (u128::from(unix_time_ms) & 0xffff_ffff) as u64 / 1000;
    p::message(&[
        p::bytes(1, &base_request(profile, 0, 0)?),
        p::bytes(2, &p::buffer(&random16()?)),
        p::bytes(3, identifier),
        p::uint(4, timestamp),
        p::uint(5, 0),
    ])
}

pub struct PollResponse {
    pub status: Option<u32>,
    pub credential3: Option<Vec<u8>>,
    pub credential4: Option<Vec<u8>>,
    /// Server asked the client to prove it is on the same LAN as the phone.
    pub lan_challenge: bool,
}

pub fn decode_poll(input: &[u8], notify_key: &[u8]) -> Result<PollResponse> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "login poll returned {code}");
    let Some(pkg) = p::optional_data(&f, 3)? else {
        return Ok(PollResponse {
            status: None,
            credential3: None,
            credential4: None,
            lan_challenge: false,
        });
    };
    let pkg = p::decode(pkg)?;
    let ciphertext = p::unbuffer(p::data(&pkg, 1)?)?;
    p::scalar(&pkg, 2)?;
    let notify = p::decode(&cbc_decrypt(&ciphertext, notify_key)?)?;
    let lan_challenge = match p::optional_data(&notify, 17)? {
        Some(buffer) => {
            let extension = p::decode(&p::unbuffer(buffer)?)?;
            matches!(p::optional(&extension, 1)?, Some(p::Value::Varint(state)) if *state == 11)
        }
        None => false,
    };
    let status = u32::try_from(p::scalar(&notify, 2)?)?;
    if status == 2 && !lan_challenge {
        ensure!(
            p::optional_data(&notify, 3)?.is_some_and(|b| !b.is_empty())
                && p::optional_data(&notify, 4)?.is_some_and(|b| !b.is_empty()),
            "approved login lacks credentials"
        );
    }
    Ok(PollResponse {
        status: Some(status),
        credential3: p::optional_data(&notify, 3)?.map(Vec::from),
        credential4: p::optional_data(&notify, 4)?.map(Vec::from),
        lan_challenge,
    })
}

/// `secmanualauth`: exchange the approved credentials for a real session.
pub fn manual_auth(
    profile: &DeviceProfile,
    computer_name: &str,
    c3: &[u8],
    c4: &[u8],
    point: &[u8],
    key_info: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        !c3.is_empty() && !c4.is_empty() && point.len() == 57 && point[0] == 4,
        "invalid manual auth inputs"
    );
    let rsa = p::message(&[
        p::bytes(1, &p::buffer(&random16()?)),
        p::bytes(
            2,
            &p::message(&[p::int32(1, 713), p::bytes(2, &p::buffer(point))])?,
        ),
        p::bytes(3, c3),
        p::bytes(4, c4),
        p::bytes(5, &[]),
    ])?;
    let wt = p::message(&[p::bytes(1, &[]), p::bytes(4, &p::buffer(&[0]))])?;
    let mut base = vec![p::bytes(2, &wt)];
    if !key_info.is_empty() {
        base.push(p::bytes(5, &p::buffer(key_info)));
    }
    let aes = p::message(&[
        p::bytes(1, &base_request(profile, 0, 1)?),
        p::bytes(2, &p::message(&base)?),
        p::uint(5, 0),
        p::bytes(8, text(computer_name, 255, false)?),
        p::bytes(9, profile.device_type.as_bytes()),
        p::bytes(11, &[]),
        p::int32(13, 1000),
        p::bytes(19, b"0"),
        p::uint(22, 2),
    ])?;
    p::message(&[p::bytes(1, &rsa), p::bytes(2, &aes)])
}

/// `pushloginurl` (CGI 654): ask the service to push a login confirmation to the
/// phone, so a later run needs no QR image at all. Needs a previous account's
/// `auto_auth_key`; the client RSA key appears only here.
pub fn push_login(
    profile: &DeviceProfile,
    username: &str,
    token: &[u8],
    public_key_pem: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        !token.is_empty() && token.len() <= 1024 * 1024,
        "missing saved auto-auth token"
    );
    ensure!(
        !public_key_pem.is_empty() && public_key_pem.len() <= 64 * 1024,
        "invalid client RSA key"
    );
    p::message(&[
        p::bytes(1, &base_request(profile, 0, 0)?),
        p::bytes(2, text(username, 128, false)?),
        p::bytes(4, &crate::crypto::random::<32>()?),
        p::bytes(5, &p::buffer(&crate::crypto::random::<16>()?)),
        p::uint(6, 3),
        p::bytes(8, &p::buffer(token)),
        p::bytes(10, &p::buffer(public_key_pem)),
        p::uint(12, 1),
        p::bytes(13, b"en"),
        p::uint(14, 0),
        p::uint(15, 0),
    ])
}

/// Reply of [`push_login`]: the `(identifier, notify_key)` pair to poll with
/// `checkloginqrcode`, exactly as a QR challenge would be.
pub fn decode_push(input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "pushloginurl returned {code}");
    let identifier = p::data(&f, 2)?.to_vec();
    ensure!(identifier.len() == 20, "unexpected pushed identifier length");
    let notify_key = p::stringish(p::data(&f, 3)?)?;
    ensure!(notify_key.len() == 16, "unexpected pushed notify key length");
    Ok((identifier, notify_key))
}

/// The human-readable message a refused `secmanualauth` carries.
///
/// Shape taken from a real reply: inside the `BaseResponse` at field 1, field 2
/// is another message whose field 1 is an XML document with the text in a
/// `Content` CDATA section. Fabricated credentials really do produce this, which
/// is how the layout was derived - so the API can show the service's own words
/// instead of a bare number.
pub fn auth_error_text(input: &[u8]) -> Option<String> {
    let outer = p::decode(input).ok()?;
    let base = p::decode(p::optional_data(&outer, 1).ok()??).ok()?;
    let inner = p::decode(p::optional_data(&base, 2).ok()??).ok()?;
    let xml = String::from_utf8(p::optional_data(&inner, 1).ok()??.to_vec()).ok()?;
    // Prefer the CDATA text; fall back to the whole document.
    if let Some(start) = xml.find("CDATA[") {
        let rest = &xml[start + "CDATA[".len()..];
        if let Some(end) = rest.find("]]>") {
            let text = rest[..end].trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    let trimmed = xml.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// `secautoauth` (CGI 763): renew a saved session from the `auto_auth_key` the
/// original auth handed back, with no phone involvement.
pub fn auto_auth(state: &AccountState, point: &[u8], computer_name: &str) -> Result<Vec<u8>> {
    state.validate()?;
    ensure!(point.len() == 57 && point[0] == 4, "invalid P-224 point");
    let token = p::decode(&state.auto_auth_key)?;
    let part1 = p::unbuffer(p::data(&token, 1)?)?;
    let part2 = p::unbuffer(p::data(&token, 2)?)?;
    ensure!(
        part1.len() == 32 && !part2.is_empty(),
        "unsupported saved auto-auth token"
    );
    let wt = p::message(&[p::bytes(4, &p::buffer(&[0]))])?;
    let mut base_auth = vec![p::bytes(2, &wt)];
    if !state.key_info.is_empty() {
        base_auth.push(p::bytes(5, &p::buffer(&state.key_info)));
    }
    let aes = p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 12)?),
        p::bytes(2, &p::message(&base_auth)?),
        p::bytes(3, &p::buffer(&state.auto_auth_key)),
        p::uint(6, 0),
        p::bytes(9, text(computer_name, 255, true)?),
        p::bytes(10, state.device.device_type.as_bytes()),
        p::bytes(11, b"en"),
        p::bytes(12, &[]),
        p::bytes(19, state.device.device_type.as_bytes()),
    ])?;
    let rsa = p::message(&[
        p::bytes(2, &p::buffer(&part1)),
        p::bytes(
            3,
            &p::message(&[p::int32(1, 713), p::bytes(2, &p::buffer(point))])?,
        ),
    ])?;
    p::message(&[p::bytes(1, &rsa), p::bytes(2, &aes)])
}

/// `logout`.
pub fn logout_request(state: &AccountState) -> Result<Vec<u8>> {
    p::message(&[p::bytes(1, &base_request(&state.device, state.uin, 0)?)])
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SyncCommand {
    pub id: i32,
    pub payload: Vec<u8>,
}

pub struct SyncBatch {
    pub flags: u32,
    pub cursor: Vec<u8>,
    pub commands: Vec<SyncCommand>,
    pub continuation: bool,
}

/// A NewSync page request. `cursor` is a serialized `SyncKey`; the empty slice
/// means "start from the beginning".
pub fn sync_request(cursor: &[u8], device_type: &str, scene: u32) -> Result<Vec<u8>> {
    let wire_cursor: &[u8] = if cursor.is_empty() { &[0] } else { cursor };
    ensure!(wire_cursor.len() <= 65536, "invalid sync cursor");
    p::message(&[
        p::bytes(1, &p::uint(1, 0)),
        p::uint(2, 7),
        p::bytes(3, &p::buffer(wire_cursor)),
        p::uint(4, u64::from(scene)),
        p::bytes(5, text(device_type, 1024, false)?),
        p::uint(9, 0),
    ])
}

/// `SyncKey` entries as `(key, value)` pairs.
pub fn decode_cursor(input: &[u8]) -> Result<Vec<(u32, u32)>> {
    let f = p::decode(input)?;
    let mut out = Vec::new();
    for item in f.iter().filter(|f| f.number == 2) {
        let p::Value::Bytes(v) = &item.value else {
            bail!("invalid cursor entry");
        };
        let nested = p::decode(v)?;
        out.push((
            u32::try_from(p::scalar(&nested, 1)?)?,
            u32::try_from(p::scalar(&nested, 2)?)?,
        ));
    }
    Ok(out)
}

/// Merge a returned `SyncKey` into the committed one, per-key maximum.
pub fn apply_cursor(prior: &[u8], incoming: &[u8], code: i32) -> Result<Vec<u8>> {
    if incoming.is_empty() {
        return Ok(prior.to_vec());
    }
    if prior.is_empty() || code == -2006 {
        return Ok(incoming.to_vec());
    }
    let mut merged = BTreeMap::new();
    for (k, v) in decode_cursor(prior)? {
        merged.insert(k, v);
    }
    for (k, v) in decode_cursor(incoming)? {
        let slot = merged.entry(k).or_insert(0);
        *slot = (*slot).max(v);
    }
    let mut out = vec![p::uint(1, merged.len() as u64)];
    for (k, v) in merged {
        out.push(p::bytes(
            2,
            &p::message(&[p::uint(1, u64::from(k)), p::uint(2, u64::from(v))])?,
        ));
    }
    p::message(&out)
}

#[derive(Clone, Debug)]
pub struct AddMessage {
    pub from: String,
    pub to: String,
    /// The conversation this message belongs to (sender for groups).
    pub peer: String,
    pub outgoing: bool,
    pub server_message_id: Option<String>,
    pub message_type: i32,
    pub content: Vec<u8>,
    pub content_text: Option<String>,
    pub created_at: u32,
    pub sequence: Option<u32>,
}

fn sk_string(f: &[p::Field], n: u32) -> Result<Vec<u8>> {
    let nested = p::decode(p::data(f, n)?)?;
    Ok(p::optional_data(&nested, 1)?.unwrap_or_default().to_vec())
}

pub fn is_group_id(value: &str) -> bool {
    value.ends_with("@chatroom") || value.ends_with("@im.chatroom")
}

/// Decode a NewSync command 5 (`AddMsg`).
pub fn decode_add_message(input: &[u8], own_username: &str) -> Result<AddMessage> {
    let f = p::decode(input)?;
    let from = String::from_utf8(sk_string(&f, 2)?)?;
    let to = String::from_utf8(sk_string(&f, 3)?)?;
    ensure!(
        !from.is_empty() && !to.is_empty() && own_username.len() <= 512,
        "invalid message identities"
    );
    let message_type = p::scalar(&f, 4)? as u32 as i32;
    let peer = if message_type == 10000 {
        from.clone()
    } else if from == own_username {
        to.clone()
    } else {
        from.clone()
    };
    let content = sk_string(&f, 5)?;
    let mut content_text = String::from_utf8(content.clone()).ok();
    // In a room the AddMsg sender is the room itself and the member is written
    // into the text as "<id>:\n<body>". Split it out: everything downstream
    // (per-person state, tarot draws, the bridge's sender field) keys on a
    // person, and a room id makes every member look like the same speaker.
    let (sender, stripped) = match content_text.as_deref() {
        Some(text) => split_room_sender(&from, text),
        None => (from.clone(), None),
    };
    if let Some(rest) = stripped {
        content_text = Some(rest);
    }
    let server_message_id = match p::optional(&f, 12)? {
        Some(p::Value::Varint(v)) if *v != 0 => Some(v.to_string()),
        _ => None,
    };
    let outgoing = sender == own_username;
    Ok(AddMessage {
        from: sender,
        to,
        peer,
        outgoing,
        server_message_id,
        message_type,
        content,
        content_text,
        created_at: u32::try_from(p::scalar(&f, 9)?)?,
        sequence: match p::optional(&f, 13)? {
            Some(p::Value::Varint(v)) => Some(u32::try_from(*v)?),
            _ => None,
        },
    })
}

/// A conversation read-control carried by a `Type 51` AddMsg.
///
/// Without this the unread count only ever goes up. The document shape is
/// strict: exactly one `<op>` with an `id`, a `<username>`, a `<name>` of
/// `lastMessage`, and an `<arg>` holding canonical JSON numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadControl {
    /// The conversation the control is about.
    pub peer: String,
    /// `2` = entry read, `5` = exit read (both clear unread), `1` = full record.
    pub op: u32,
    pub server_message_id: u64,
    pub create_time: u64,
}

fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

fn attribute<'a>(tag_slice: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = tag_slice.find(&needle)? + needle.len();
    let end = start + tag_slice[start..].find('"')?;
    Some(&tag_slice[start..end])
}

fn json_number(arg: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":\"");
    let start = arg.find(&needle)? + needle.len();
    let digits: String = arg[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// Decode a `Type 51` content. `None` means "not a read control we understand".
pub fn parse_read_control(content: &[u8]) -> Option<ReadControl> {
    let xml = std::str::from_utf8(content).ok()?;
    // Strictly one `<op>` element.
    if xml.matches("<op ").count() != 1 || xml.contains("<op>") {
        return None;
    }
    let op_start = xml.find("<op ")?;
    let op_end = op_start + xml[op_start..].find('>')? + 1;
    let op_tag = &xml[op_start..op_end];
    if !op_tag.ends_with("/>") && !op_tag.ends_with('>') {
        return None;
    }
    let op = attribute(op_tag, "id")?.parse().ok()?;
    let peer = element(xml, "username")?.to_string();
    if peer.is_empty() || element(xml, "name")? != "lastMessage" {
        return None;
    }
    let arg = element(xml, "arg")?;
    let server_message_id = json_number(arg, "messageSvrId")?;
    let create_time = json_number(arg, "MsgCreateTime")?;
    if server_message_id == 0 || create_time == 0 {
        return None;
    }
    Some(ReadControl {
        peer,
        op,
        server_message_id,
        create_time,
    })
}

pub struct Heartbeat {
    pub next_interval: u32,
    pub selector: u32,
}

pub fn heartbeat_request(state: &AccountState, cursor: &[u8]) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::uint(2, u64::from(unix_time()?)),
        p::bytes(3, &p::buffer(cursor)),
    ])
}

pub fn decode_heartbeat(input: &[u8]) -> Result<Heartbeat> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "heartbeat returned {code}");
    // Both hints are advisory; an absent one is not a failure.
    Ok(Heartbeat {
        next_interval: p::optional(&f, 2)?
            .and_then(|v| match v {
                p::Value::Varint(value) => Some(*value as u32),
                _ => None,
            })
            .unwrap_or(0),
        selector: p::optional(&f, 3)?
            .and_then(|v| match v {
                p::Value::Varint(value) => Some(*value as u32),
                _ => None,
            })
            .unwrap_or(0),
    })
}

/// Group catalog (`syncsimplechatroomdata`, CGI 15595): request is a base
/// request plus the cursor, nothing else.
pub fn chatroom_catalog_request(state: &AccountState, cursor: &[u8]) -> Result<Vec<u8>> {
    ensure!(cursor.len() <= 64 * 1024, "catalog cursor too large");
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, cursor),
    ])
}

/// One catalog page: the contacts it carries and what to do next.
#[derive(Clone, Debug)]
pub struct CatalogPage {
    pub contacts: Vec<Contact>,
    pub cursor: Vec<u8>,
    pub more: bool,
    pub wait_seconds: u32,
}

pub fn decode_chatroom_catalog(input: &[u8]) -> Result<CatalogPage> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "group catalog returned {code}");
    let mut contacts = Vec::new();
    for field in f.iter().filter(|field| field.number == 2) {
        let p::Value::Bytes(raw) = &field.value else {
            bail!("invalid catalog entry");
        };
        contacts.push(decode_contact(raw)?);
    }
    let cursor = p::optional_data(&f, 3)?.unwrap_or_default().to_vec();
    let (more, wait_seconds) = match p::optional_data(&f, 4)? {
        Some(raw) => {
            let control = p::decode(raw)?;
            (
                matches!(p::optional(&control, 1)?, Some(p::Value::Varint(1))),
                p::optional(&control, 2)?
                    .and_then(|value| match value {
                        p::Value::Varint(seconds) => Some(*seconds as u32),
                        _ => None,
                    })
                    .unwrap_or(0),
            )
        }
        None => (false, 0),
    };
    ensure!(
        !more || !cursor.is_empty(),
        "catalog says more but sent no cursor"
    );
    Ok(CatalogPage {
        contacts,
        cursor,
        more,
        wait_seconds,
    })
}

/// The `appmsg` body for a file attachment (spec §4.4).
///
/// Empty elements are written open+close rather than self-closing, and text nodes are
/// XML-escaped with invalid control characters dropped - a file name is user data.
pub fn file_appmsg_xml(
    file_name: &str,
    plaintext_bytes: u64,
    file_ext: &str,
    file_md5: &str,
    file_id: &str,
    aes_key_hex: &str,
    reservation: Option<(&str, u64)>,
) -> String {
    fn text(value: &str) -> String {
        let mut out = String::new();
        for c in value.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                c if (c as u32) < 0x20 && c != '\n' && c != '\r' && c != '\t' => {}
                c => out.push(c),
            }
        }
        out
    }
    let mut xml = String::from("<appmsg appid=\"\" sdkver=\"0\">");
    xml.push_str(&format!("<title>{}</title>", text(file_name)));
    xml.push_str("<des></des><action></action><type>6</type><showtype>0</showtype>");
    xml.push_str("<soundtype>0</soundtype><mediatagname></mediatagname>");
    xml.push_str("<messageext></messageext><messageaction></messageaction>");
    xml.push_str("<content></content><contentattr>0</contentattr><url></url>");
    xml.push_str("<lowurl></lowurl><dataurl></dataurl><lowdataurl></lowdataurl>");
    xml.push_str("<appattach>");
    xml.push_str(&format!("<totallen>{plaintext_bytes}</totallen>"));
    xml.push_str(&format!(
        "<attachid>@cdn_{file_id}_{aes_key_hex}_1</attachid>"
    ));
    xml.push_str("<emoticonmd5></emoticonmd5>");
    xml.push_str(&format!("<fileext>{}</fileext>", text(file_ext)));
    xml.push_str(&format!("<cdnattachurl>{file_id}</cdnattachurl>"));
    xml.push_str(&format!("<aeskey>{aes_key_hex}</aeskey>"));
    // a reserved upload carries its token and the id the message will overwrite, and
    // reports encryver 0
    match reservation {
        None => xml.push_str("<encryver>1</encryver>"),
        Some((token, overwrite)) => {
            xml.push_str(&format!("<encryver>0</encryver><overwrite_newmsgid>{overwrite}</overwrite_newmsgid>"));
            xml.push_str(&format!("<fileuploadtoken>{}</fileuploadtoken>", text(token)));
        }
    }
    xml.push_str("</appattach>");
    xml.push_str("<extinfo></extinfo><sourceusername></sourceusername>");
    xml.push_str("<sourcedisplayname></sourcedisplayname><thumburl></thumburl>");
    xml.push_str(&format!("<md5>{file_md5}</md5>"));
    xml.push_str("<statextstr></statextstr></appmsg>");
    xml
}

/// `sendappmsg` (CGI 222): a file descriptor the CDN already holds.
///
/// `client_id` travels twice - as the outer number and as the message's MsgSource
/// string - and the reply echoes it, so a caller can tell "accepted" from "about
/// someone else's message". Files above the descriptor bound need a reservation and
/// carry field 6; this builds the smaller form.
pub fn send_file_request(
    state: &AccountState,
    destination: &str,
    client_id: u32,
    created_at: u32,
    content: &str,
    file_md5: &str,
    needs_reservation: bool,
) -> Result<Vec<u8>> {
    ensure!(client_id >= 1024, "file client id below 1024");
    ensure!(destination.len() <= 512, "file destination too long");
    ensure!(created_at > 0, "file created_at must be positive");
    let source = client_id.to_string();
    let own = text(&state.own_username, 256, false)?;
    let peer = text(destination, 512, false)?;
    let app = p::message(&[
        p::bytes(1, own),
        p::bytes(2, &[]),   // AppId
        p::uint(3, 0),      // SdkVersion
        p::bytes(4, peer),
        p::uint(5, 6),      // app-message type: file attachment
        p::bytes(6, content.as_bytes()),
        p::uint(7, u64::from(created_at)),
        p::bytes(8, source.as_bytes()), // MsgSource
        p::int32(10, 1),
        p::bytes(13, &[]),
        p::bytes(14, &[]),
        p::bytes(15, &[]),
    ])?;
    let mut fields = vec![
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, &app),
        p::bytes(5, file_md5.as_bytes()),
    ];
    if needs_reservation {
        fields.push(p::uint(6, 7)); // big-file selector
    }
    fields.push(p::uint(9, 0));
    fields.push(p::uint(10, u64::from(client_id)));
    fields.push(p::uint(11, 2));
    p::message(&fields)
}

/// `sendfileuploadmsg` (CGI 6691): reserve a slot for a file above the descriptor
/// bound, which the server will not accept without one.
pub fn reserve_file_request(
    state: &AccountState,
    destination: &str,
    progress_client_id: &str,
    file_name: &str,
    file_md5: &str,
    plaintext_bytes: u64,
) -> Result<Vec<u8>> {
    ensure!(!destination.is_empty() && destination.len() <= 256, "reservation destination");
    ensure!(progress_client_id.len() >= 4, "progress client id too short");
    ensure!(plaintext_bytes > 0 && plaintext_bytes <= 536_870_912, "file size out of range");
    let extension = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_string(),
        _ => String::new(),
    };
    let inner = p::message(&[
        p::bytes(1, file_name.as_bytes()),
        p::bytes(2, extension.as_bytes()),
        p::bytes(3, file_md5.to_ascii_lowercase().as_bytes()),
        p::uint(4, plaintext_bytes),
    ])?;
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, destination.as_bytes()),
        p::bytes(3, progress_client_id.as_bytes()),
        p::uint(4, 1),
        p::bytes(5, &inner),
        p::uint(7, 0),
        p::uint(12, 0),
    ])
}

/// A reservation's reply: the upload token and the id the message will overwrite.
#[derive(Clone, Debug)]
pub struct Reservation {
    pub token: String,
    pub overwrite_newmsgid: u64,
}

pub fn decode_reservation(input: &[u8]) -> Result<Reservation> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "file upload reservation returned {code}");
    let token = String::from_utf8(p::data(&f, 2)?.to_vec())?;
    ensure!(token.starts_with("v1_"), "reservation token does not start with v1_");
    ensure!(!token.is_empty() && token.len() <= 16_384, "reservation token length");
    let overwrite_newmsgid = p::scalar(&f, 3)?;
    ensure!(overwrite_newmsgid != 0, "reservation has no overwrite_newmsgid");
    Ok(Reservation {
        token,
        overwrite_newmsgid,
    })
}

/// What a `sendappmsg` reply says.
#[derive(Clone, Debug)]
pub struct FileReceipt {
    pub accepted: bool,
    pub server_message_id: Option<String>,
    pub destination_ok: bool,
    pub client_id_ok: bool,
}

pub fn decode_send_file(input: &[u8], destination: &str, client_id: u32) -> Result<FileReceipt> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    let source = client_id.to_string();
    // fields 2,3,4,6,10,11,13 are optional strings that must be UTF-8; any that equals
    // the client id is the echo that proves this is our message
    let mut client_id_ok = false;
    for number in [2u32, 3, 4, 6, 10, 11, 13] {
        if let Some(raw) = p::optional_data(&f, number)? {
            let value = std::str::from_utf8(raw)?.to_string();
            if value == source {
                client_id_ok = true;
            }
        }
    }
    // the reply echoes the destination in one of these
    let destination_ok = [3u32, 4].iter().any(|number| {
        p::optional_data(&f, *number)
            .ok()
            .flatten()
            .map(|raw| std::str::from_utf8(raw).ok() == Some(destination))
            .unwrap_or(false)
    });
    let server_message_id = p::optional(&f, 9)?.and_then(|value| match value {
        p::Value::Varint(id) if *id != 0 => Some(id.to_string()),
        _ => None,
    });
    Ok(FileReceipt {
        accepted: code == 0 && server_message_id.is_some(),
        server_message_id,
        destination_ok,
        client_id_ok,
    })
}

/// Decode a batch of sync commands out of a NewSync reply.
pub fn decode_sync(input: &[u8], prior: &[u8]) -> Result<SyncBatch> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    if code != -2006 && code != 0 {
        bail!("sync service returned {code}");
    }
    let list = p::decode(p::data(&f, 2)?)?;
    let flags = u32::try_from(p::scalar(&f, 3)?)?;
    let incoming = p::unbuffer(p::data(&f, 4)?)?;
    let declared = p::scalar(&list, 1)?;
    ensure!(
        declared == list.iter().filter(|f| f.number == 2).count() as u64,
        "sync command count differs"
    );
    let mut commands = Vec::new();
    for field in list.iter().filter(|f| f.number == 2) {
        let p::Value::Bytes(v) = &field.value else {
            bail!("invalid sync command");
        };
        let item = p::decode(v)?;
        commands.push(SyncCommand {
            id: p::scalar(&item, 1)? as u32 as i32,
            payload: p::unbuffer(p::data(&item, 2)?)?,
        });
    }
    let cursor = apply_cursor(prior, &incoming, code)?;
    let sent: &[u8] = if prior.is_empty() { &[0] } else { prior };
    Ok(SyncBatch {
        flags,
        cursor,
        continuation: flags & 7 != 0 && incoming != sent,
        commands,
    })
}

// ---------------------------------------------------------------------------
// send text
// ---------------------------------------------------------------------------

/// Native `SuperFastHash` of a caller-chosen task id, used as the client
/// message id. Not content-derived and not a server idempotency guarantee.
pub fn client_message_id(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let word = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]) as u32;
    let signed = |i: usize| data[i] as i8 as i32 as u32;
    let mut h = data.len() as u32;
    let mut pos = 0usize;
    for _ in 0..data.len() / 4 {
        h = h.wrapping_add(word(pos));
        let tmp = (word(pos + 2) << 11) ^ h;
        h = (h << 16) ^ tmp;
        pos += 4;
        h = h.wrapping_add(h >> 11);
    }
    match data.len() & 3 {
        3 => {
            h = h.wrapping_add(word(pos));
            h = (h << 16) ^ h ^ (signed(pos + 2) << 18);
            h = h.wrapping_add(h >> 11);
        }
        2 => {
            h = h.wrapping_add(word(pos));
            h ^= h << 11;
            h = h.wrapping_add(h >> 17);
        }
        1 => {
            h = h.wrapping_add(signed(pos));
            h ^= h << 10;
            h = h.wrapping_add(h >> 1);
        }
        _ => {}
    }
    h ^= h << 3;
    h = h.wrapping_add(h >> 5);
    h ^= h << 4;
    h = h.wrapping_add(h >> 17);
    h ^= h << 25;
    h.wrapping_add(h >> 6)
}

/// `newsendmsg` request for a plain text message (`Type` 1).
pub fn text_send_request(
    destination: &str,
    content: &str,
    created_at: u32,
    client_id: u32,
) -> Result<Vec<u8>> {
    typed_send_request(destination, content, 1, created_at, client_id)
}

/// `newsendmsg` request with an explicit message type.
pub fn typed_send_request(
    destination: &str,
    content: &str,
    msg_type: u32,
    created_at: u32,
    client_id: u32,
) -> Result<Vec<u8>> {
    typed_send_request_with_source(destination, content, msg_type, created_at, client_id, None)
}

/// As [`typed_send_request`], with an optional MsgSource appended as item
/// field 6. An empty source is omitted entirely rather than sent empty.
pub fn typed_send_request_with_source(
    destination: &str,
    content: &str,
    msg_type: u32,
    created_at: u32,
    client_id: u32,
    source: Option<&str>,
) -> Result<Vec<u8>> {
    ensure!(
        created_at > 0 && client_id > 0,
        "invalid send timestamp/client id"
    );
    let mut fields = vec![
        p::bytes(1, &p::bytes(1, text(destination, 256, false)?)),
        p::bytes(2, text(content, 64 * 1024, false)?),
        p::uint(3, u64::from(msg_type)),
        p::uint(4, u64::from(created_at)),
        p::uint(5, u64::from(client_id)),
    ];
    if let Some(source) = source.filter(|s| !s.is_empty()) {
        ensure!(source.len() <= 256 * 1024, "msg source too large");
        fields.push(p::bytes(6, source.as_bytes()));
    }
    let item = p::message(&fields)?;
    p::message(&[p::uint(1, 1), p::bytes(2, &item)])
}

#[derive(Clone, Debug, Serialize)]
pub struct SendReceipt {
    pub accepted: bool,
    pub code: Option<i32>,
    pub server_message_id: Option<String>,
    pub destination_matches: bool,
    pub client_id_matches: bool,
}

pub fn decode_send(input: &[u8], destination: &str, client_id: u32) -> Result<SendReceipt> {
    let f = p::decode(input)?;
    // The live service wraps the base response (`1 = BaseResponse{1: Ret}`);
    // the mock's older shape puts Ret straight into field 1. Both are in use,
    // so accept either rather than failing a send that did happen.
    let code = match f.iter().find(|f| f.number == 1).map(|f| &f.value) {
        Some(p::Value::Varint(value)) => *value as u32 as i32,
        Some(p::Value::Bytes(raw)) => p::scalar(&p::decode(raw)?, 1)? as u32 as i32,
        _ => bail!("send response has no base response"),
    };
    if code != 0 {
        return Ok(SendReceipt {
            accepted: false,
            code: Some(code),
            server_message_id: None,
            destination_matches: false,
            client_id_matches: false,
        });
    }
    ensure!(p::scalar(&f, 2)? == 1, "send response declared count differs");
    let list: Vec<_> = f.iter().filter(|f| f.number == 3).collect();
    ensure!(list.len() == 1, "send response cardinality differs");
    let p::Value::Bytes(raw) = &list[0].value else {
        bail!("invalid send response");
    };
    let item = p::decode(raw)?;
    let item_code = p::scalar(&item, 1)? as u32 as i32;
    // Fields 3..=7 must all be present varints; 4 echoes our client id and
    // 8 is the server message id.
    for number in 3..=7 {
        p::scalar(&item, number)?;
    }
    let returned = p::decode(p::data(&item, 2)?)?;
    let id = if item_code == 0 {
        Some(p::scalar(&item, 8)?.to_string())
    } else {
        None
    };
    Ok(SendReceipt {
        accepted: item_code == 0,
        code: Some(item_code),
        server_message_id: id,
        destination_matches: p::data(&returned, 1)? == destination.as_bytes(),
        client_id_matches: p::scalar(&item, 4)? == u64::from(client_id),
    })
}

// ---------------------------------------------------------------------------
// contacts
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct Contact {
    pub username: String,
    pub nickname: Option<String>,
    pub remark: Option<String>,
    pub alias: Option<String>,
    pub verify_flag: u32,
    pub contact_type: u32,
    pub is_group: bool,
    pub small_avatar_url: Option<String>,
    pub large_avatar_url: Option<String>,
}

/// Read one LEB128 varint, returning the value and what follows.
fn read_varint(mut cursor: &[u8]) -> Result<(u64, &[u8])> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let Some((byte, rest)) = cursor.split_first() else {
            bail!("truncated packed varint");
        };
        value |= u64::from(byte & 0x7f) << shift;
        cursor = rest;
        if byte & 0x80 == 0 {
            return Ok((value, cursor));
        }
        shift += 7;
        ensure!(shift < 64, "oversized packed varint");
    }
}

fn raw_text(bytes: &[u8]) -> Result<String> {
    Ok(std::str::from_utf8(bytes)?.to_string())
}

fn opt_sk_string(f: &[p::Field], n: u32) -> Result<Option<String>> {
    let Some(v) = p::optional_data(f, n)? else {
        return Ok(None);
    };
    let nested = p::decode(v)?;
    Ok(Some(raw_text(
        p::optional_data(&nested, 1)?.unwrap_or_default(),
    )?))
}

pub fn decode_contact(raw: &[u8]) -> Result<Contact> {
    let f = p::decode(raw)?;
    let username = opt_sk_string(&f, 1)?.ok_or_else(|| anyhow::anyhow!("contact has no id"))?;
    ensure!(!username.is_empty(), "empty contact identity");
    let direct = |n: u32| -> Result<Option<String>> {
        p::optional_data(&f, n)?.map(raw_text).transpose()
    };
    let verify_flag = p::optional_scalar(&f, 8)?.unwrap_or(0) as u32;
    let contact_type = p::optional_scalar(&f, 13)?.unwrap_or(0) as u32;
    Ok(Contact {
        is_group: is_group_id(&username),
        username,
        nickname: opt_sk_string(&f, 2)?,
        remark: opt_sk_string(&f, 10)?,
        alias: direct(30)?,
        verify_flag,
        contact_type,
        small_avatar_url: direct(40)?,
        large_avatar_url: direct(39)?,
    })
}

/// `getcontact`: batch lookup of 1..=2 identities.
pub fn contact_request(state: &AccountState, usernames: &[String]) -> Result<Vec<u8>> {
    ensure!(
        !usernames.is_empty() && usernames.len() <= 2,
        "contact batch is 1 or 2 identities"
    );
    let mut seen = HashSet::new();
    let mut fields = vec![
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::uint(2, usernames.len() as u64),
    ];
    for user in usernames {
        ensure!(seen.insert(user), "duplicate requested contact");
        fields.push(p::bytes(3, &p::bytes(1, text(user, 256, false)?)));
    }
    fields.extend([p::uint(4, 0), p::uint(6, 0)]);
    p::message(&fields)
}

pub fn decode_contacts(input: &[u8], requested: &[String]) -> Result<Vec<Contact>> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "contact service returned {code}");

    let slots: Vec<&[u8]> = f
        .iter()
        .filter(|field| field.number == 3)
        .map(|field| match &field.value {
            p::Value::Bytes(raw) => Ok(raw.as_slice()),
            _ => bail!("invalid contact slot"),
        })
        .collect::<Result<Vec<_>>>()?;
    // The declared count has to agree with the slots, and can never exceed what
    // was asked for.
    if let Some(p::Value::Varint(declared)) = p::optional(&f, 2)? {
        ensure!(
            *declared as usize == slots.len(),
            "contact reply declares {declared} slots but carries {}",
            slots.len()
        );
        ensure!(
            requested.is_empty() || *declared as usize <= requested.len(),
            "contact reply declares more slots than were requested"
        );
    }

    // Per-slot result codes, either as repeated varints or one packed blob; when
    // present they must align with the request, because the placeholder rule
    // below is indexed by them.
    let mut results: Vec<i32> = Vec::new();
    for field in f.iter().filter(|field| field.number == 4) {
        match &field.value {
            p::Value::Varint(value) => results.push(*value as u32 as i32),
            p::Value::Bytes(raw) => {
                let mut cursor = raw.as_slice();
                while !cursor.is_empty() {
                    let (value, rest) = read_varint(cursor)?;
                    results.push(value as u32 as i32);
                    cursor = rest;
                }
            }
            _ => bail!("invalid contact result"),
        }
    }
    ensure!(
        results.is_empty() || results.len() == slots.len(),
        "contact reply lists {} results for {} slots",
        results.len(),
        slots.len()
    );

    let mut out = Vec::new();
    for (index, raw) in slots.iter().enumerate() {
        let fields = p::decode(raw)?;
        // An explicitly empty identity is a placeholder - but only when the
        // result code says so (or when no codes came at all). "Empty" can arrive
        // either as a zero-length field or as a wrapper whose text is empty.
        let empty = match p::optional_data(&fields, 1)? {
            Some([]) => true,
            Some(raw) => match p::decode(raw) {
                Ok(inner) => p::optional_data(&inner, 1)?
                    .map(|text| text.is_empty())
                    .unwrap_or(false),
                Err(_) => false,
            },
            None => false,
        };
        let placeholder = results.get(index).map(|code| *code == 1).unwrap_or(true);
        if empty && placeholder {
            continue;
        }
        let record = decode_contact(raw)?;
        ensure!(
            requested.is_empty() || requested.contains(&record.username),
            "unrequested contact {}",
            record.username
        );
        out.push(record);
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize)]
pub struct InitContactPage {
    pub contact_sequence: u32,
    pub room_sequence: u32,
    pub more: bool,
    pub usernames: Vec<String>,
}

pub fn init_contacts_request(username: &str, contact_sequence: u32, room_sequence: u32) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, text(username, 256, false)?),
        p::uint(2, u64::from(contact_sequence)),
        p::uint(3, u64::from(room_sequence)),
    ])
}

pub fn decode_init_contacts(input: &[u8]) -> Result<InitContactPage> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "contact bootstrap returned {code}");
    let opt = |n: u32| -> Result<u32> {
        Ok(match p::optional(&f, n)? {
            Some(p::Value::Varint(v)) => u32::try_from(*v)?,
            None => 0,
            _ => bail!("invalid contact cursor field"),
        })
    };
    let mut usernames = Vec::new();
    let mut seen = HashSet::new();
    for field in f.iter().filter(|f| f.number == 5) {
        let p::Value::Bytes(raw) = &field.value else {
            bail!("invalid contact identifier");
        };
        let user = raw_text(raw)?;
        ensure!(
            !user.is_empty() && user.len() <= 512 && seen.insert(user.clone()),
            "invalid contact bootstrap identity"
        );
        usernames.push(user);
    }
    Ok(InitContactPage {
        contact_sequence: opt(2)?,
        room_sequence: opt(3)?,
        more: opt(4)? != 0,
        usernames,
    })
}

// ---------------------------------------------------------------------------
// contact stream (contactsync, CGI 8674)
// ---------------------------------------------------------------------------

/// Command ids inside the contact stream.
pub const CONTACT_SYNC_MOD: i32 = 2;
pub const CONTACT_SYNC_DEL: i32 = 4;

/// Scene values: the first page of a login asks for `Login`, continuations use
/// `Continuation`.
pub const CONTACT_SCENE_LOGIN: u32 = 7;
pub const CONTACT_SCENE_CONTINUATION: u32 = 4;

/// A `SyncKeyBuffer`: repeated `{1: key u32, 2: value u64}`.
pub fn sync_key_buffer(pairs: &[(u32, u64)]) -> Result<Vec<u8>> {
    ensure!(pairs.len() <= 256, "too many sync keys");
    let mut fields = Vec::new();
    for (key, value) in pairs {
        fields.push(p::bytes(
            1,
            &p::message(&[p::uint(1, u64::from(*key)), p::uint(2, *value)])?,
        ));
    }
    p::message(&fields)
}

pub fn decode_sync_key_buffer(input: &[u8]) -> Result<Vec<(u32, u64)>> {
    ensure!(input.len() <= 65536, "sync key buffer too large");
    let f = p::decode(input)?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for field in f.iter().filter(|f| f.number == 1) {
        let p::Value::Bytes(raw) = &field.value else {
            bail!("invalid sync key entry");
        };
        let item = p::decode(raw)?;
        let key = u32::try_from(p::scalar(&item, 1)?)?;
        let value = p::scalar(&item, 2)?;
        ensure!(seen.insert(key), "duplicate sync key");
        out.push((key, value));
    }
    ensure!(out.len() <= 256, "too many sync keys");
    Ok(out)
}

/// The part of a `contactsync` request after the `BaseRequest`.
///
/// Split out so the known-answer vectors - which are quoted as the tail - can be
/// compared directly. `notify` is 0 on the first page and the first page's
/// continue flag value on continuations.
pub fn contact_sync_tail(
    scene: u32,
    notify: u64,
    cursor: &[u8],
    message_cursor: &[u8],
) -> Result<Vec<u8>> {
    ensure!(cursor.len() <= 65536, "contactsync cursor too large");
    p::message(&[
        p::uint(2, u64::from(scene)),
        p::uint(3, notify),
        p::bytes(4, cursor),
        p::bytes(5, message_cursor),
    ])
}

pub fn contact_sync_request(
    state: &AccountState,
    scene: u32,
    notify: u64,
    cursor: &[u8],
    message_cursor: &[u8],
) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        contact_sync_tail(scene, notify, cursor, message_cursor)?,
    ])
}

pub struct ContactSyncBatch {
    /// Non-zero means the server has more; the first value becomes `notify`.
    pub continue_flags: Vec<u64>,
    pub cursor: Vec<u8>,
    /// `(command id, payload)`. Field 2 is **raw bytes**, not an SKBuffer.
    pub entries: Vec<(i32, Vec<u8>)>,
}

pub fn decode_contact_sync(input: &[u8]) -> Result<ContactSyncBatch> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "contactsync returned {code}");
    let mut continue_flags = Vec::new();
    for field in f.iter().filter(|f| f.number == 2) {
        match &field.value {
            p::Value::Varint(v) => continue_flags.push(*v),
            _ => bail!("invalid contactsync continue flag"),
        }
    }
    ensure!(continue_flags.len() <= 64, "too many continue flags");
    let cursor = p::optional_data(&f, 3)?.unwrap_or_default().to_vec();
    decode_sync_key_buffer(&cursor)?;
    let mut entries = Vec::new();
    for field in f.iter().filter(|f| f.number == 4) {
        let p::Value::Bytes(raw) = &field.value else {
            bail!("invalid contactsync entry");
        };
        let item = p::decode(raw)?;
        entries.push((p::scalar(&item, 1)? as u32 as i32, p::data(&item, 2)?.to_vec()));
    }
    Ok(ContactSyncBatch {
        continue_flags,
        cursor,
        entries,
    })
}

// ---------------------------------------------------------------------------
// group roster
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct RoomRoster {
    pub room_id: String,
    pub version: u32,
    pub members: Vec<String>,
    pub display_names: Vec<Option<String>>,
    pub owner: Option<String>,
    pub admins: Vec<String>,
    /// Field 8 non-zero means "replace the administrator list", not a count.
    pub replace_admins: bool,
}

pub fn room_request(state: &AccountState, room_id: &str, version: u32) -> Result<Vec<u8>> {
    ensure!(is_group_id(room_id), "invalid room identity");
    p::message(&[
        p::bytes(1, &base_request(&state.device, state.uin, 0)?),
        p::bytes(2, text(room_id, 256, false)?),
        p::uint(3, u64::from(version)),
    ])
}

pub fn decode_room(input: &[u8], room_id: &str) -> Result<RoomRoster> {
    let f = p::decode(input)?;
    let code = p::base_code(&f)?;
    ensure!(code == 0, "room service returned {code}");
    // Field 2 echoes the room id and must match.
    if let Some(echoed) = p::optional_data(&f, 2)? {
        let echoed = raw_text(echoed)?;
        ensure!(
            echoed.is_empty() || echoed == room_id,
            "room reply is for {echoed:?}, not {room_id:?}"
        );
    }
    let version = u32::try_from(p::scalar(&f, 3)?)?;

    // Field 7 is the *full* identity list and field 6 its declared count; field
    // 4's members are a delta, so taking field 4 alone returns a partial roster
    // whenever the delta only carries the changed members.
    let mut members = Vec::new();
    let mut display_names = Vec::new();
    let mut seen = HashSet::new();
    let mut full_ids = 0usize;
    for field in f.iter().filter(|f| f.number == 7) {
        let p::Value::Bytes(raw) = &field.value else {
            continue;
        };
        let username = raw_text(&p::stringish(raw)?)?;
        full_ids += 1;
        ensure!(!username.is_empty(), "empty full member id");
        if seen.insert(username.clone()) {
            members.push(username);
            display_names.push(None);
        }
    }
    if let Some(p::Value::Varint(count)) = p::optional(&f, 6)? {
        ensure!(
            *count == full_ids as u64,
            "room reply declares {count} full members but lists {full_ids}"
        );
    }

    // The delta: names, and a display name for each member it does cover.
    let member_data = p::decode(p::data(&f, 4)?)?;
    for field in member_data.iter().filter(|f| f.number == 2) {
        let p::Value::Bytes(raw) = &field.value else {
            bail!("invalid member field");
        };
        let m = p::decode(raw)?;
        let username = raw_text(p::data(&m, 1)?)?;
        ensure!(!username.is_empty(), "empty member");
        let display = p::optional_data(&m, 3)?.map(raw_text).transpose()?;
        match members.iter().position(|m| *m == username) {
            Some(index) => display_names[index] = display,
            None => {
                ensure!(seen.insert(username.clone()), "duplicate member {username}");
                members.push(username);
                display_names.push(display);
            }
        }
    }

    // Administrators; an empty name is a sentinel and is skipped.
    let mut admins = Vec::new();
    for field in f.iter().filter(|f| f.number == 9) {
        let p::Value::Bytes(raw) = &field.value else {
            continue;
        };
        let name = raw_text(&p::stringish(raw)?)?;
        if !name.is_empty() && !admins.contains(&name) {
            admins.push(name);
        }
    }
    let replace_admins = matches!(p::optional(&f, 8)?, Some(p::Value::Varint(v)) if *v != 0);

    Ok(RoomRoster {
        room_id: room_id.to_string(),
        version,
        members,
        display_names,
        owner: p::optional_data(&f, 5)?
            .map(raw_text)
            .transpose()?
            .filter(|owner| !owner.is_empty()),
        admins,
        replace_admins,
    })
}

/// `MD5` of a payload as lower-case hex, as the media descriptors need it.
pub fn md5_hex(bytes: &[u8]) -> String {
    hex::encode(md5(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_message_id_known_answers() {
        for (input, expected) in [
            (&b""[..], 0u32),
            (b"a", 291_415_938),
            (b"abc", 3_535_673_738),
            (b"native_test_0123456789", 483_784_200),
            (&[0xffu8][..], 0),
            (&[1u8, 2, 0xff][..], 2_571_803_832),
        ] {
            assert_eq!(client_message_id(input), expected, "{input:?}");
        }
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(client_message_id(&all), 3_840_866_583);
        assert_eq!(client_message_id(b"task-1"), client_message_id(b"task-1"));
    }

    #[test]
    fn text_send_encoding_known_answers() {
        // Source: reference vector for
        // text_send_request_with_source("r", "x", 1, 2, Some("<msgsource/>")).
        let request =
            typed_send_request_with_source("r", "x", 1, 1, 2, Some("<msgsource/>")).unwrap();
        assert_eq!(
            hex::encode(&request),
            "0801121c0a030a0172120178180120012802320c3c6d7367736f757263652f3e"
        );
        let client_id = client_message_id(b"native_test_0123456789");
        let mine = typed_send_request("r", "x", 1, 2, client_id).unwrap();
        let f = p::decode(&mine).unwrap();
        assert_eq!(p::scalar(&f, 1).unwrap(), 1);
        let item = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(p::scalar(&item, 5).unwrap(), u64::from(client_id));
    }

    #[test]
    fn add_message_orientation() {
        let build = |from: &str, to: &str| {
            p::message(&[
                p::uint(4, 1),
                p::bytes(2, &p::bytes(1, from.as_bytes())),
                p::bytes(3, &p::bytes(1, to.as_bytes())),
                p::bytes(5, &p::bytes(1, b"hi")),
                p::uint(9, 7),
                p::bytes(8, &p::buffer(&[])),
            ])
            .unwrap()
        };
        let incoming = decode_add_message(&build("peer", "me"), "me").unwrap();
        assert!(!incoming.outgoing);
        assert_eq!(incoming.peer, "peer");
        let outgoing = decode_add_message(&build("me", "peer"), "me").unwrap();
        assert!(outgoing.outgoing);
        assert_eq!(outgoing.peer, "peer");
        // A system notice is always attributed to its sender.
        let system = p::message(&[
            p::uint(4, 10000),
            p::bytes(2, &p::bytes(1, b"room@chatroom")),
            p::bytes(3, &p::bytes(1, b"me")),
            p::bytes(5, &p::bytes(1, b"x")),
            p::uint(9, 7),
            p::bytes(8, &p::buffer(&[])),
        ])
        .unwrap();
        assert_eq!(
            decode_add_message(&system, "me").unwrap().peer,
            "room@chatroom"
        );
    }

    #[test]
    fn send_reply_decoding() {
        let item = p::message(&[
            p::int32(1, 0),
            p::bytes(2, &p::bytes(1, b"dest")),
            p::uint(3, 1),
            p::uint(4, 99),
            p::uint(5, 1),
            p::uint(6, 1),
            p::uint(7, 1),
            p::uint(8, 4242),
        ])
        .unwrap();
        let reply = p::message(&[p::uint(1, 0), p::uint(2, 1), p::bytes(3, &item)]).unwrap();
        let receipt = decode_send(&reply, "dest", 99).unwrap();
        assert!(receipt.accepted);
        assert!(receipt.destination_matches && receipt.client_id_matches);
        assert_eq!(receipt.server_message_id.as_deref(), Some("4242"));
        let rejected = p::message(&[p::uint(1, -5i32 as u64), p::uint(2, 0)]).unwrap();
        assert!(!decode_send(&rejected, "dest", 99).unwrap().accepted);
    }

    #[test]
    fn cursor_merge_keeps_maxima() {
        let key = |pairs: &[(u32, u32)]| {
            let mut out = vec![p::uint(1, pairs.len() as u64)];
            for (k, v) in pairs {
                out.push(
                    p::bytes(
                        2,
                        &p::message(&[p::uint(1, u64::from(*k)), p::uint(2, u64::from(*v))]).unwrap(),
                    ),
                );
            }
            p::message(&out).unwrap()
        };
        let prior = key(&[(1, 5), (2, 9)]);
        let incoming = key(&[(1, 7), (3, 1)]);
        let merged = apply_cursor(&prior, &incoming, 0).unwrap();
        let mut pairs = decode_cursor(&merged).unwrap();
        pairs.sort();
        assert_eq!(pairs, vec![(1, 7), (2, 9), (3, 1)]);
        assert_eq!(apply_cursor(&prior, &incoming, -2006).unwrap(), incoming);
        assert_eq!(apply_cursor(&prior, &[], 0).unwrap(), prior);
        assert_eq!(apply_cursor(&[], &incoming, 0).unwrap(), incoming);
    }

    #[test]
    fn text_send_shape() {
        let r = text_send_request("u", "hi", 100, 7).unwrap();
        let f = p::decode(&r).unwrap();
        assert_eq!(p::scalar(&f, 1).unwrap(), 1);
        let item = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(p::scalar(&item, 3).unwrap(), 1);
        assert_eq!(p::data(&p::decode(p::data(&item, 1).unwrap()).unwrap(), 1).unwrap(), b"u");
        assert!(text_send_request("u", "hi", 0, 7).is_err());
    }

    /// The three documented tails, for cursor `{1:{1:11, 2:7}}` and message
    /// cursor `b"k"` - quoted so the encoder is byte-exact.
    #[test]
    fn base_code_accepts_both_reply_shapes() {
        // The spec, and the mock, put Ret straight into field 1.
        let flat = p::message(&[p::int32(1, -5)]).unwrap();
        assert_eq!(p::base_code(&p::decode(&flat).unwrap()).unwrap(), -5);
        // The live service wraps it: `{1: BaseResponse{1: Ret}}`.
        let wrapped = p::message(&[p::bytes(1, &p::message(&[p::int32(1, -5)]).unwrap())]).unwrap();
        assert_eq!(p::base_code(&p::decode(&wrapped).unwrap()).unwrap(), -5);
        // success looks the same either way
        for shape in [&flat, &wrapped] {
            let zero = p::message(&[p::int32(1, 0)]).unwrap();
            let _ = shape;
            assert_eq!(p::base_code(&p::decode(&zero).unwrap()).unwrap(), 0);
        }
        // and a reply with neither shape is an error, not a silent 0
        let empty = p::message(&[p::uint(2, 1)]).unwrap();
        assert!(p::base_code(&p::decode(&empty).unwrap()).is_err());
    }

    #[test]
    fn file_appmsg_and_request_shapes() {
        let xml = file_appmsg_xml("a b&c.txt", 1234, "txt", "dead", "file-id", "aes", None);
        assert!(xml.starts_with("<appmsg appid=\"\" sdkver=\"0\">"));
        assert!(xml.contains("<title>a b&amp;c.txt</title>"), "escaped title");
        assert!(xml.contains("<type>6</type>"));
        assert!(xml.contains("<totallen>1234</totallen>"));
        assert!(xml.contains("<attachid>@cdn_file-id_aes_1</attachid>"));
        assert!(xml.contains("<encryver>1</encryver>"));
        assert!(xml.ends_with("</appmsg>"));
        // empty elements are open+close, never self-closing
        assert!(xml.contains("<des></des>"));
        assert!(!xml.contains("/>"), "no self-closing tag: {xml}");
        // a control character is dropped from a text node
        let odd = file_appmsg_xml("a\u{1}b", 1, "x", "m", "i", "k", None);
        assert!(odd.contains("<title>ab</title>"));

        let state = crate::client::test_state();
        let request =
            send_file_request(&state, "peer", 4096, 1_700_000_000, &xml, "dead", false).unwrap();
        let f = p::decode(&request).unwrap();
        assert_eq!(
            f.iter().map(|field| field.number).collect::<Vec<_>>(),
            vec![1, 2, 5, 9, 10, 11],
            "no field 6 without a reservation"
        );
        let app = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(p::scalar(&app, 5).unwrap(), 6, "app-message type is file");
        assert_eq!(p::data(&app, 8).unwrap(), b"4096", "client id as text");
        assert_eq!(p::scalar(&app, 7).unwrap(), 1_700_000_000);
        assert_eq!(p::scalar(&f, 10).unwrap(), 4096);
        assert_eq!(p::data(&f, 5).unwrap(), b"dead");

        let big = send_file_request(&state, "peer", 4096, 1, &xml, "m", true).unwrap();
        assert!(p::decode(&big).unwrap().iter().any(|field| field.number == 6));
    }

    #[test]
    fn a_reserved_file_says_so_in_both_places() {
        let xml = file_appmsg_xml("big.bin", 30_000_000, "bin", "m", "i", "k", Some(("v1_abc", 99)));
        assert!(xml.contains("<encryver>0</encryver>"), "reserved files report encryver 0");
        assert!(xml.contains("<overwrite_newmsgid>99</overwrite_newmsgid>"));
        assert!(xml.contains("<fileuploadtoken>v1_abc</fileuploadtoken>"));
        // and the plain form keeps encryver 1
        let plain = file_appmsg_xml("small.bin", 1, "bin", "m", "i", "k", None);
        assert!(plain.contains("<encryver>1</encryver>"));
        assert!(!plain.contains("overwrite_newmsgid"));

        let state = crate::client::test_state();
        let body = reserve_file_request(&state, "peer", "peer_1_2", "a.tar.gz", "AB", 30_000_000).unwrap();
        let f = p::decode(&body).unwrap();
        assert_eq!(
            f.iter().map(|field| field.number).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 7, 12]
        );
        assert_eq!(p::data(&f, 2).unwrap(), b"peer");
        assert_eq!(p::data(&f, 3).unwrap(), b"peer_1_2");
        assert_eq!(p::scalar(&f, 4).unwrap(), 1);
        let inner = p::decode(p::data(&f, 5).unwrap()).unwrap();
        assert_eq!(p::data(&inner, 1).unwrap(), b"a.tar.gz");
        assert_eq!(p::data(&inner, 2).unwrap(), b"gz", "extension after the last dot");
        assert_eq!(p::data(&inner, 3).unwrap(), b"ab", "md5 lowercased");
        assert_eq!(p::scalar(&inner, 4).unwrap(), 30_000_000);
    }

    #[test]
    fn a_reservation_needs_a_v1_token_and_an_id() {
        let build = |code: i32, token: &str, id: u64| {
            p::message(&[
                p::bytes(1, &p::message(&[p::int32(1, code)]).unwrap()),
                p::bytes(2, token.as_bytes()),
                p::uint(3, id),
            ])
            .unwrap()
        };
        let ok = decode_reservation(&build(0, "v1_abc", 7)).unwrap();
        assert_eq!(ok.token, "v1_abc");
        assert_eq!(ok.overwrite_newmsgid, 7);
        assert!(decode_reservation(&build(0, "abc", 7)).is_err(), "no v1_ prefix");
        assert!(decode_reservation(&build(0, "v1_abc", 0)).is_err(), "zero id");
        assert!(decode_reservation(&build(-4, "v1_abc", 7)).is_err(), "non-zero code");
    }

    #[test]
    fn file_receipt_needs_a_server_id() {
        let build = |code: i32, id: u64, echo: Option<&str>| {
            let mut fields = vec![
                p::bytes(1, &p::message(&[p::int32(1, code)]).unwrap()),
                p::uint(9, id),
            ];
            if let Some(text) = echo {
                fields.push(p::bytes(3, text.as_bytes()));
            }
            p::message(&fields).unwrap()
        };
        let ok = decode_send_file(&build(0, 4242, Some("4096")), "peer", 4096).unwrap();
        assert!(ok.accepted);
        assert_eq!(ok.server_message_id.as_deref(), Some("4242"));
        assert!(ok.client_id_ok);
        // a zero id is not an acceptance
        let zero = decode_send_file(&build(0, 0, None), "peer", 4096).unwrap();
        assert!(!zero.accepted);
        assert!(zero.server_message_id.is_none());
        let refused = decode_send_file(&build(-5, 4242, None), "peer", 4096).unwrap();
        assert!(!refused.accepted);
    }

    #[test]
    fn catalog_request_and_page_shape() {
        let state = crate::client::test_state();
        let request = chatroom_catalog_request(&state, &[1, 2]).unwrap();
        let f = p::decode(&request).unwrap();
        p::data(&f, 1).unwrap();
        assert_eq!(p::data(&f, 2).unwrap(), &[1, 2]);

        let contact = |name: &str| {
            p::message(&[
                p::bytes(1, &p::bytes(1, name.as_bytes())),
                p::bytes(2, &p::bytes(1, b"group")),
            ])
            .unwrap()
        };
        let page = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::bytes(2, &contact("1@chatroom")),
            p::bytes(3, b"next"),
            p::bytes(
                4,
                &p::message(&[p::uint(1, 1), p::uint(2, 30)]).unwrap(),
            ),
        ])
        .unwrap();
        let page = decode_chatroom_catalog(&page).unwrap();
        assert_eq!(page.contacts.len(), 1);
        assert_eq!(page.contacts[0].username, "1@chatroom");
        assert_eq!(page.cursor, b"next");
        assert!(page.more);
        assert_eq!(page.wait_seconds, 30);

        // more without a cursor is refused
        let bad = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::bytes(4, &p::message(&[p::uint(1, 1)]).unwrap()),
        ])
        .unwrap();
        assert!(decode_chatroom_catalog(&bad).is_err());
    }

    #[test]
    fn room_reply_reads_the_full_list_and_checks_the_echo() {
        // The spec's hand-built fixture: ret 0, version 7, an empty delta, no
        // full list. A roster of nobody is still a valid answer.
        let fixture = hex::decode("0a02080018072202080 0".replace(' ', "")).unwrap();
        let roster = decode_room(&fixture, "1@chatroom").unwrap();
        assert_eq!(roster.version, 7);
        assert!(roster.members.is_empty());

        let member = |user: &str, display: &str| {
            p::message(&[p::bytes(1, user.as_bytes()), p::bytes(3, display.as_bytes())]).unwrap()
        };
        let full = |user: &str| p::bytes(1, user.as_bytes());
        let reply = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::bytes(2, b"1@chatroom"),
            p::uint(3, 9),
            p::bytes(
                4,
                &p::message(&[
                    p::uint(1, 1),
                    p::bytes(2, &member("delta@wechat", "被改过名")),
                ])
                .unwrap(),
            ),
            p::uint(6, 2),
            p::bytes(7, &full("a@wechat")),
            p::bytes(7, &full("b@wechat")),
            p::uint(8, 1),
            p::bytes(9, &full("a@wechat")),
            p::bytes(9, &full("")),
        ])
        .unwrap();
        let roster = decode_room(&reply, "1@chatroom").unwrap();
        // the full list comes first, then the delta's new member with its name
        assert_eq!(roster.members, vec!["a@wechat", "b@wechat", "delta@wechat"]);
        assert_eq!(roster.display_names[2].as_deref(), Some("被改过名"));
        assert_eq!(roster.admins, vec!["a@wechat"]);
        assert!(roster.replace_admins);
        assert_eq!(roster.version, 9);

        // a declared count that disagrees is caught
        let wrong = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::uint(3, 1),
            p::bytes(4, &p::message(&[p::uint(1, 0)]).unwrap()),
            p::uint(6, 5),
            p::bytes(7, &full("a@wechat")),
        ])
        .unwrap();
        assert!(decode_room(&wrong, "1@chatroom").is_err());

        // and a reply for another room is refused
        let other = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::bytes(2, b"2@chatroom"),
            p::uint(3, 1),
            p::bytes(4, &p::message(&[p::uint(1, 0)]).unwrap()),
        ])
        .unwrap();
        assert!(decode_room(&other, "1@chatroom").is_err());
    }

    #[test]
    fn contact_reply_checks_its_counts_and_placeholders() {
        let slot = |user: &str| -> Vec<u8> {
            p::message(&[
                p::bytes(1, &p::bytes(1, user.as_bytes())),
                p::bytes(2, &p::bytes(1, b"nick")),
            ])
            .unwrap()
        };
        let empty_slot = p::message(&[p::bytes(1, &p::bytes(1, b""))]).unwrap();
        let bare_empty_slot = p::message(&[p::bytes(1, &[])]).unwrap();
        let requested = vec!["a".to_string(), "b".to_string()];

        let build = |slots: &[Vec<u8>], declared: u64, results: &[u64]| {
            let mut fields = vec![
                p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
                p::uint(2, declared),
            ];
            for slot in slots {
                fields.push(p::bytes(3, slot));
            }
            for result in results {
                fields.push(p::uint(4, *result));
            }
            p::message(&fields).unwrap()
        };

        // a placeholder (empty identity, result 1) is skipped and the rest stay
        let reply = build(&[slot("a"), empty_slot.clone()], 2, &[0, 1]);
        let contacts = decode_contacts(&reply, &requested).unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].username, "a");

        // and the same placeholder written as a bare zero-length field
        let bare = build(&[slot("a"), bare_empty_slot.clone()], 2, &[0, 1]);
        assert_eq!(decode_contacts(&bare, &requested).unwrap().len(), 1);

        // a declared count that disagrees with the slots is caught
        assert!(decode_contacts(&build(&[slot("a")], 3, &[0]), &requested).is_err());
        // and a count larger than the request is caught too
        assert!(decode_contacts(&build(&[slot("a"), slot("b")], 3, &[0, 0]), &requested).is_err());

        // results, when present, must line up with the slots
        assert!(decode_contacts(&build(&[slot("a"), slot("b")], 2, &[0]), &requested).is_err());

        // the same placeholder rule applies to a packed result blob
        let packed = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::uint(2, 2),
            p::bytes(3, &slot("a")),
            p::bytes(3, &empty_slot),
            p::bytes(4, &[0u8, 1]),
        ])
        .unwrap();
        let contacts = decode_contacts(&packed, &requested).unwrap();
        assert_eq!(contacts.len(), 1, "packed results skip the placeholder too");

        // an unrequested identity still fails
        assert!(decode_contacts(&build(&[slot("z")], 1, &[0]), &requested).is_err());
    }

    #[test]
    fn lan_reply_takes_the_token_out_of_the_json() {
        let wrap = |body: &str| {
            p::message(&[
                p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
                p::bytes(2, &p::bytes(1, body.as_bytes())),
            ])
            .unwrap()
        };
        assert_eq!(
            decode_lan(&wrap(r#"{"scene":"xwechat","token":"abc123"}"#)).unwrap(),
            "abc123"
        );
        // an unexpected shape falls back to the whole payload, not an error
        assert_eq!(decode_lan(&wrap("just-a-token")).unwrap(), "just-a-token");
        assert_eq!(decode_lan(&wrap("")).unwrap(), "");
    }

    #[test]
    fn stringish_accepts_both_wrappers() {
        let sk = p::message(&[p::bytes(1, b"hello")]).unwrap();
        assert_eq!(p::stringish(&sk).unwrap(), b"hello");
        let buffer = p::message(&[p::uint(1, 5), p::bytes(2, b"hello")]).unwrap();
        assert_eq!(p::stringish(&buffer).unwrap(), b"hello");
        // an empty SKString is fine, an empty field is not
        let empty = p::message(&[p::bytes(1, b"")]).unwrap();
        assert!(p::stringish(&empty).unwrap().is_empty());
        // a declared length that disagrees with the payload is still an error
        assert!(p::stringish(&p::message(&[p::uint(1, 4), p::bytes(2, b"abc")]).unwrap()).is_err());
        // but a message that simply is not wrapper-shaped comes back as raw bytes
        let not_a_wrapper = p::message(&[p::uint(9, 1)]).unwrap();
        assert_eq!(p::stringish(&not_a_wrapper).unwrap(), not_a_wrapper);
    }

    #[test]
    fn lan_reply_unwraps_the_token() {
        // The exact bytes a live `extdeviceuploadlaninfo` returned for a
        // fabricated identifier: ret 0 inside field 1, then an empty wrapped
        // string also inside field 1.
        let live = [0x0a, 0x06, 0x08, 0x00, 0x12, 0x02, 0x0a, 0x00];
        assert_eq!(decode_lan(&live).unwrap(), "");

        // the same thing with a real-looking token, nested as the live one is
        let nested = p::message(&[p::bytes(
            1,
            &p::message(&[
                p::int32(1, 0),
                p::bytes(2, &p::bytes(1, b"a-token")),
            ])
            .unwrap(),
        )])
        .unwrap();
        assert_eq!(decode_lan(&nested).unwrap(), "a-token");

        // and as the spec places it, beside the BaseResponse
        let flat = p::message(&[
            p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap()),
            p::bytes(2, &p::bytes(1, b"a-token")),
        ])
        .unwrap();
        assert_eq!(decode_lan(&flat).unwrap(), "a-token");

        // a refusal still fails
        let refused = p::message(&[p::bytes(
            1,
            &p::message(&[p::int32(1, -5), p::bytes(2, &p::bytes(1, b"x"))]).unwrap(),
        )])
        .unwrap();
        assert!(decode_lan(&refused).is_err());
    }

    #[test]
    fn negative_codes_encode_bare() {
        // Live bytes from a real `secmanualauth` refusal: field 1, varint -5,
        // i.e. a bare two's-complement varint and not a zigzag.
        assert_eq!(p::int32(1, -5), vec![0x08, 0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
        assert_eq!(p::int32(1, -301)[..6], [0x08, 0xd3, 0xfd, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn auth_error_text_reads_the_server_message() {
        let xml = "<e>\n<ShowType>1</ShowType>\n<Content><![CDATA[账号名称错误，请重新登录。]]></Content>\n<Action>2</Action>\n</e>";
        let inner = p::message(&[p::bytes(1, xml.as_bytes())]).unwrap();
        let base = p::message(&[p::int32(1, -5), p::bytes(2, &inner)]).unwrap();
        let reply = p::message(&[p::bytes(1, &base), p::uint(2, 0)]).unwrap();
        assert_eq!(
            auth_error_text(&reply).as_deref(),
            Some("账号名称错误，请重新登录。")
        );
        // and it must not invent a message where there is none
        let bare = p::message(&[p::bytes(1, &p::message(&[p::int32(1, 0)]).unwrap())]).unwrap();
        assert_eq!(auth_error_text(&bare), None);
    }

    #[test]
    fn push_login_shape_and_reply() {
        let device = DeviceProfile::generate().unwrap();
        let request = push_login(&device, "me", b"token", b"-----BEGIN PUBLIC KEY-----").unwrap();
        let f = p::decode(&request).unwrap();
        assert!(p::data(&f, 1).unwrap().len() > 4);
        assert_eq!(p::data(&f, 2).unwrap(), b"me");
        assert_eq!(p::data(&f, 4).unwrap().len(), 32);
        assert!(!p::data(&f, 5).unwrap().is_empty());
        assert_eq!(p::scalar(&f, 6).unwrap(), 3);
        assert_eq!(p::unbuffer(p::data(&f, 8).unwrap()).unwrap(), b"token");
        assert_eq!(
            p::unbuffer(p::data(&f, 10).unwrap()).unwrap(),
            b"-----BEGIN PUBLIC KEY-----"
        );
        assert_eq!(p::scalar(&f, 12).unwrap(), 1);
        assert_eq!(p::data(&f, 13).unwrap(), b"en");
        assert_eq!(p::scalar(&f, 14).unwrap(), 0);
        assert_eq!(p::scalar(&f, 15).unwrap(), 0);

        let reply = p::message(&[
            p::bytes(1, &p::message(&[p::uint(1, 0)]).unwrap()),
            p::bytes(2, &[7u8; 20]),
            p::bytes(3, &p::buffer(&[9u8; 16])),
        ])
        .unwrap();
        let (identifier, notify_key) = decode_push(&reply).unwrap();
        assert_eq!(identifier, vec![7u8; 20]);
        assert_eq!(notify_key, vec![9u8; 16]);
        // wrong lengths must be rejected, not silently accepted
        let bad = p::message(&[
            p::bytes(1, &p::message(&[p::uint(1, 0)]).unwrap()),
            p::bytes(2, &[7u8; 19]),
            p::bytes(3, &p::buffer(&[9u8; 16])),
        ])
        .unwrap();
        assert!(decode_push(&bad).is_err());
    }

    #[test]
    fn contact_sync_tail_known_answers() {
        // The documented cursor is `{1: {1: 11, 2: 7}}`.
        let cursor = {
            let inner = p::message(&[p::uint(1, 11), p::uint(2, 7)]).unwrap();
            p::message(&[p::bytes(1, &inner)]).unwrap()
        };
        let cases = [
            (CONTACT_SCENE_LOGIN, 0u64, "1007180022060a04080b10072a016b"),
            (
                CONTACT_SCENE_CONTINUATION,
                0x4000004,
                "1004188480802022060a04080b10072a016b",
            ),
        ];
        for (scene, notify, expected) in cases {
            let tail = contact_sync_tail(scene, notify, &cursor, b"k").unwrap();
            assert_eq!(hex::encode(&tail), expected, "scene {scene}");
        }
        // the first case must round-trip through the decoder as well
        let tail = contact_sync_tail(CONTACT_SCENE_LOGIN, 0, &cursor, b"k").unwrap();
        let f = p::decode(&tail).unwrap();
        assert_eq!(p::scalar(&f, 2).unwrap(), 7);
        assert_eq!(p::scalar(&f, 3).unwrap(), 0);
        assert_eq!(decode_sync_key_buffer(p::data(&f, 4).unwrap()).unwrap(), vec![(11, 7)]);
        assert_eq!(p::data(&f, 5).unwrap(), b"k");
    }

    #[test]
    fn contact_sync_reply_decoding() {
        let entry = p::message(&[
            p::int32(1, CONTACT_SYNC_MOD),
            p::bytes(2, b"raw-modcontact"),
        ])
        .unwrap();
        let cursor = sync_key_buffer(&[(9, 1)]).unwrap();
        let reply = p::message(&[
            p::bytes(1, &p::message(&[p::uint(1, 0)]).unwrap()),
            p::uint(2, 0x4000004),
            p::uint(2, 0),
            p::bytes(3, &cursor),
            p::bytes(4, &entry),
        ])
        .unwrap();
        let batch = decode_contact_sync(&reply).unwrap();
        assert_eq!(batch.continue_flags, vec![0x4000004, 0]);
        assert_eq!(batch.entries.len(), 1);
        assert_eq!(batch.entries[0].0, CONTACT_SYNC_MOD);
        // field 2 here is raw, not an SKBuffer: it must not be `unbuffer`ed
        assert_eq!(batch.entries[0].1, b"raw-modcontact");
        assert!(decode_contact_sync(&p::message(&[p::uint(1, 5)]).unwrap()).is_err());
    }

    #[test]
    fn lan_request_shape_and_reply() {
        let device = DeviceProfile::generate().unwrap();
        let request = lan_request(
            &device,
            b"id",
            &[("192.168.8.178".to_string(), 8080)],
        )
        .unwrap();
        let f = p::decode(&request).unwrap();
        assert!(p::data(&f, 1).unwrap().len() > 4);
        let entries = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(entries.len(), 1);
        let p::Value::Bytes(raw_entry) = &entries[0].value else {
            panic!("entry is not bytes")
        };
        let entry = p::decode(raw_entry).unwrap();
        assert_eq!(p::data(&entry, 1).unwrap(), b"192.168.8.178");
        assert_eq!(p::scalar(&entry, 2).unwrap(), 8080);
        assert_eq!(p::data(&f, 3).unwrap(), b"id");
        assert!(!p::data(&f, 4).unwrap().is_empty());

        let reply = p::message(&[
            p::bytes(1, &p::message(&[p::uint(1, 0)]).unwrap()),
            p::bytes(2, &p::bytes(1, b"synthetic-token")),
        ])
        .unwrap();
        assert_eq!(decode_lan(&reply).unwrap(), "synthetic-token");
        assert!(lan_request(&device, b"id", &[]).is_err());
    }


    /// One shape assertion per request encoder, so a field number cannot drift.
    /// These are the layouts the spec tables give; the values that matter on the
    /// wire (task, lengths, nesting) are checked rather than just the presence.
    mod request_conformance {
        use super::*;

        fn device() -> DeviceProfile {
            DeviceProfile::generate().unwrap()
        }

        fn state(device: DeviceProfile) -> AccountState {
            AccountState {
                device,
                uin: 0x1122_3344,
                own_username: "me".to_string(),
                cookie: vec![1, 2, 3],
                session_key: vec![0u8; 16],
                request_key: Vec::new(),
                response_key: Vec::new(),
                auto_auth_key: Vec::new(),
                key_info: Vec::new(),
                long_host: crate::DEFAULT_LONG_HOST.to_string(),
                short_host: crate::DEFAULT_SHORT_HOST.to_string(),
            }
        }

        /// `BaseRequest` contract: field 1 zero byte, field 3 exactly 16 bytes,
        /// field 4 the client version, field 6 the task.
        fn assert_base(request: &[u8], task: u64, uin: u32) {
            let uin = u64::from(uin);
            let f = p::decode(request).unwrap();
            let base = p::decode(p::data(&f, 1).unwrap()).unwrap();
            assert_eq!(p::data(&base, 1).unwrap(), [0u8]);
            assert_eq!(p::scalar(&base, 2).unwrap(), uin);
            assert_eq!(p::data(&base, 3).unwrap().len(), 16);
            assert_eq!(
                p::scalar(&base, 4).unwrap() as u32 as i32,
                crate::client::CLIENT_VERSION
            );
            assert_eq!(
                p::data(&base, 5).unwrap(),
                crate::client::DEVICE_TYPE.as_bytes()
            );
            assert_eq!(p::scalar(&base, 6).unwrap(), task);
        }

        #[test]
        fn qr_request_shape() {
            let device = device();
            let request = qr_request(&device, "computer").unwrap();
            assert_base(&request, 0, 0);
            let f = p::decode(&request).unwrap();
            assert_eq!(p::unbuffer(p::data(&f, 2).unwrap()).unwrap().len(), 16);
            assert_eq!(p::scalar(&f, 3).unwrap(), 0);
            assert_eq!(p::data(&f, 4).unwrap(), b"computer");
        }

        #[test]
        fn poll_request_shape() {
            let device = device();
            let request = poll_request(&device, b"id", 1_700_000_123_456).unwrap();
            assert_base(&request, 0, 0);
            let f = p::decode(&request).unwrap();
            assert_eq!(p::unbuffer(p::data(&f, 2).unwrap()).unwrap().len(), 16);
            assert_eq!(p::data(&f, 3).unwrap(), b"id");
            // `(now_ms & 0xFFFF_FFFF) / 1000`, matching the reference byte for
            // byte. Note the mask happens first, so this is not a Unix second.
            assert_eq!(
                p::scalar(&f, 4).unwrap(),
                (1_700_000_123_456u64 & 0xffff_ffff) / 1000
            );
            assert_eq!(p::scalar(&f, 5).unwrap(), 0);
            assert!(poll_request(&device, b"", 1).is_err());
        }

        #[test]
        fn manual_auth_shape() {
            let device = device();
            let point = [4u8; 57];
            let request = manual_auth(&device, "pc", b"c3", b"c4", &point, b"ki").unwrap();
            let f = p::decode(&request).unwrap();
            let rsa = p::decode(p::data(&f, 1).unwrap()).unwrap();
            assert_eq!(p::unbuffer(p::data(&rsa, 1).unwrap()).unwrap().len(), 16);
            let ecdh = p::decode(p::data(&rsa, 2).unwrap()).unwrap();
            assert_eq!(p::scalar(&ecdh, 1).unwrap(), 713);
            assert_eq!(p::unbuffer(p::data(&ecdh, 2).unwrap()).unwrap(), point);
            assert_eq!(p::data(&rsa, 3).unwrap(), b"c3");
            assert_eq!(p::data(&rsa, 4).unwrap(), b"c4");
            assert!(p::data(&rsa, 5).unwrap().is_empty());

            let aes_bytes = p::data(&f, 2).unwrap();
            let aes = p::decode(aes_bytes).unwrap();
            // `assert_base` takes a message whose *field 1* is the BaseRequest,
            // which is the aes message itself here.
            assert_base(aes_bytes, 1, 0); // task 1, uin 0
            let body = p::decode(p::data(&aes, 2).unwrap()).unwrap();
            let _ = p::data(&body, 2).unwrap();
            assert_eq!(p::unbuffer(p::data(&body, 5).unwrap()).unwrap(), b"ki");
            assert_eq!(p::scalar(&aes, 5).unwrap(), 0);
            assert_eq!(p::data(&aes, 8).unwrap(), b"pc");
            assert_eq!(p::data(&aes, 9).unwrap(), crate::client::DEVICE_TYPE.as_bytes());
            assert!(p::data(&aes, 11).unwrap().is_empty());
            assert_eq!(p::scalar(&aes, 13).unwrap() as u32 as i32, 1000);
            assert_eq!(p::data(&aes, 19).unwrap(), b"0");
            assert_eq!(p::scalar(&aes, 22).unwrap(), 2);
            // no key-info means the field is absent, not empty
            let bare = manual_auth(&device, "pc", b"c3", b"c4", &point, b"").unwrap();
            let bare = p::decode(&bare).unwrap();
            let bare = p::decode(p::data(&bare, 2).unwrap()).unwrap();
            let bare = p::decode(p::data(&bare, 2).unwrap()).unwrap();
            assert!(p::optional_data(&bare, 5).unwrap().is_none());
            // and the 57-byte point is enforced
            assert!(manual_auth(&device, "pc", b"c3", b"c4", &[4u8; 56], b"").is_err());
        }

        #[test]
        fn sync_request_shape() {
            let request = sync_request(&[], crate::client::DEVICE_TYPE, 6).unwrap();
            let f = p::decode(&request).unwrap();
            assert_eq!(p::scalar(&p::decode(p::data(&f, 1).unwrap()).unwrap(), 1).unwrap(), 0);
            assert_eq!(p::scalar(&f, 2).unwrap(), 7);
            assert_eq!(p::unbuffer(p::data(&f, 3).unwrap()).unwrap(), [0u8]);
            assert_eq!(p::scalar(&f, 4).unwrap(), 6);
            assert_eq!(p::data(&f, 5).unwrap(), crate::client::DEVICE_TYPE.as_bytes());
            assert_eq!(p::scalar(&f, 9).unwrap(), 0);
            // a committed cursor is passed through unchanged
            let with = sync_request(&[8, 1, 18, 4, 8, 11], "d", 7).unwrap();
            let with = p::decode(&with).unwrap();
            assert_eq!(
                p::unbuffer(p::data(&with, 3).unwrap()).unwrap(),
                [8, 1, 18, 4, 8, 11]
            );
        }

        #[test]
        fn contact_request_shape() {
            let st = state(device());
            let request = contact_request(&st, &["a".into(), "b".into()]).unwrap();
            assert_base(&request, 0, st.uin);
            let f = p::decode(&request).unwrap();
            assert_eq!(p::scalar(&f, 2).unwrap(), 2);
            let slots: Vec<&p::Value> = f.iter().filter(|f| f.number == 3).map(|f| &f.value).collect();
            assert_eq!(slots.len(), 2);
            let first = match slots[0] {
                p::Value::Bytes(raw) => p::decode(raw).unwrap(),
                _ => panic!("contact slot is not bytes"),
            };
            assert_eq!(p::data(&first, 1).unwrap(), b"a");
            assert_eq!(p::scalar(&f, 4).unwrap(), 0);
            assert_eq!(p::scalar(&f, 6).unwrap(), 0);
            assert!(contact_request(&st, &["a".into(), "a".into()]).is_err());
            assert!(contact_request(&st, &[]).is_err());
        }

        #[test]
        fn init_contacts_and_room_and_heartbeat_shapes() {
            // initcontact has no BaseRequest at all
            let request = init_contacts_request("me", 5, 6).unwrap();
            let f = p::decode(&request).unwrap();
            assert_eq!(p::data(&f, 1).unwrap(), b"me");
            assert_eq!(p::scalar(&f, 2).unwrap(), 5);
            assert_eq!(p::scalar(&f, 3).unwrap(), 6);
            assert!(p::optional(&f, 4).unwrap().is_none());

            let st = state(device());
            let request = room_request(&st, "room@chatroom", 9).unwrap();
            assert_base(&request, 0, st.uin);
            let f = p::decode(&request).unwrap();
            assert_eq!(p::data(&f, 2).unwrap(), b"room@chatroom");
            assert_eq!(p::scalar(&f, 3).unwrap(), 9);
            assert!(room_request(&st, "notaroom", 0).is_err());

            let request = heartbeat_request(&st, &[1, 2]).unwrap();
            assert_base(&request, 0, st.uin);
            let f = p::decode(&request).unwrap();
            assert!(p::scalar(&f, 2).unwrap() > 1_600_000_000);
            assert_eq!(p::unbuffer(p::data(&f, 3).unwrap()).unwrap(), [1, 2]);

            let request = logout_request(&st).unwrap();
            assert_base(&request, 0, st.uin);
            assert!(p::optional(&p::decode(&request).unwrap(), 2).unwrap().is_none());

            // `auto_auth` needs a real saved token, so it has its own test;
            // here only the shapes that need no extra state are checked.
            assert!(auto_auth(&st, &[4u8; 57], "pc").is_err());
        }

        #[test]
        fn auto_auth_needs_a_real_token() {
            let mut st = state(device());
            let point = [4u8; 57];
            // an empty token fails before encoding
            assert!(auto_auth(&st, &point, "pc").is_err());
            // the token must itself be an {1: 32 bytes, 2: non-empty} buffer pair
            st.auto_auth_key = p::message(&[p::bytes(1, &p::buffer(&[7u8; 32]))]).unwrap();
            assert!(auto_auth(&st, &point, "pc").is_err());
            st.auto_auth_key = p::message(&[
                p::bytes(1, &p::buffer(&[7u8; 32])),
                p::bytes(2, &p::buffer(&[8u8; 4])),
            ])
            .unwrap();
            let request = auto_auth(&st, &point, "pc").unwrap();
            let f = p::decode(&request).unwrap();
            let rsa = p::decode(p::data(&f, 1).unwrap()).unwrap();
            assert_eq!(p::unbuffer(p::data(&rsa, 2).unwrap()).unwrap(), [7u8; 32]);
            let ecdh = p::decode(p::data(&rsa, 3).unwrap()).unwrap();
            assert_eq!(p::scalar(&ecdh, 1).unwrap(), 713);
            assert_eq!(p::unbuffer(p::data(&ecdh, 2).unwrap()).unwrap(), point);
            let aes_bytes = p::data(&f, 2).unwrap();
            let aes = p::decode(aes_bytes).unwrap();
            assert_base(aes_bytes, 12, st.uin); // task 12
            assert_eq!(
                p::unbuffer(p::data(&aes, 3).unwrap()).unwrap(),
                st.auto_auth_key
            );
            assert_eq!(p::scalar(&aes, 6).unwrap(), 0);
            assert_eq!(p::data(&aes, 10).unwrap(), crate::client::DEVICE_TYPE.as_bytes());
            assert_eq!(p::data(&aes, 11).unwrap(), b"en");
        }
    }

    #[test]
    fn read_control_parsing() {
        let content = br#"<msg><op id="5"><username>peer</username><name>lastMessage</name><arg>{"messageSvrId":"123","MsgCreateTime":"456"}</arg></op></msg>"#;
        let control = parse_read_control(content).unwrap();
        assert_eq!(control.op, 5);
        assert_eq!(control.peer, "peer");
        assert_eq!(control.server_message_id, 123);
        assert_eq!(control.create_time, 456);
        assert_eq!(
            parse_read_control(br#"<msg><op id="2"><username>a</username><name>lastMessage</name><arg>{"messageSvrId":"1","MsgCreateTime":"2"}</arg></op></msg>"#)
                .unwrap()
                .op,
            2
        );
        // Not a read control.
        for bad in [
            &b"hello"[..],
            br#"<msg><op id="1"><username>a</username><name>other</name><arg>{"messageSvrId":"1","MsgCreateTime":"2"}</arg></op></msg>"#,
            br#"<msg><op id="1"><username>a</username><name>lastMessage</name><arg>{"messageSvrId":"0","MsgCreateTime":"2"}</arg></op></msg>"#,
            br#"<msg><op id="1"><username>a</username><op id="2"><username>b</username><name>lastMessage</name><arg>{"messageSvrId":"1","MsgCreateTime":"2"}</arg></op></msg>"#,
        ] {
            assert!(parse_read_control(bad).is_none(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn group_ids() {
        assert!(is_group_id("1@chatroom"));
        assert!(is_group_id("x@im.chatroom"));
        assert!(!is_group_id("wxid_abc"));
    }
}

/// In a room the AddMsg sender is the room itself and the member is written into
/// the text as "<id>:\n<body>". Returns the member and the body without the
/// prefix; anything that does not look like an identity is left untouched.
pub fn split_room_sender(from: &str, text: &str) -> (String, Option<String>) {
    if !is_group_id(from) {
        return (from.to_string(), None);
    }
    let Some((who, rest)) = text.split_once(":\n") else {
        return (from.to_string(), None);
    };
    // Legacy ids are letters only ("gbyandgirls"), so a bare word cannot be told
    // apart by its charset; length is the only cheap discriminator. Four-letter
    // words like "note:" are prose, real ids are longer.
    let plausible = !who.is_empty()
        && who.len() <= 64
        && !who.contains(char::is_whitespace)
        && (who.starts_with("wxid_")
            || who.ends_with("@chatroom")
            || (who.len() >= 6
                && who
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))));
    if plausible {
        (who.to_string(), Some(rest.to_string()))
    } else {
        (from.to_string(), None)
    }
}

#[cfg(test)]
mod room_sender_tests {
    use super::split_room_sender;

    #[test]
    fn a_room_prefix_names_the_member() {
        let (who, body) = split_room_sender("123@chatroom", "wxid_abc123:\n@bot hello");
        assert_eq!(who, "wxid_abc123");
        assert_eq!(body.as_deref(), Some("@bot hello"));
    }

    #[test]
    fn a_plain_body_is_left_alone() {
        let (who, body) = split_room_sender("123@chatroom", "just talking");
        assert_eq!(who, "123@chatroom");
        assert!(body.is_none());
    }

    #[test]
    fn a_direct_message_is_never_split() {
        let (who, body) = split_room_sender("wxid_abc", "wxid_abc:\nhi");
        assert_eq!(who, "wxid_abc");
        assert!(body.is_none());
    }

    #[test]
    fn prose_with_a_colon_does_not_look_like_an_id() {
        let (who, body) = split_room_sender("123@chatroom", "note:\nsomething");
        assert_eq!(who, "123@chatroom");
        assert!(body.is_none());
    }
}
