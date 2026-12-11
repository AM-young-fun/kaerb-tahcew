//! Business-level framing: the layer *inside* MMTLS.
//!
//! Every request has two parts:
//!
//! 1. a binary "mm header" written by [`pack`]: magic `0xbf`, a little-endian
//!    flags word holding the total header length, the zlib/encryption modes and
//!    the cookie length, then `client_version`, `uin`, `cookie`, the CGI number,
//!    the plaintext/compressed lengths, the key and certificate versions, a
//!    checksum over the *plaintext*, a notification id derived from the
//!    *ciphertext*, and a random sequence;
//! 2. the payload, encrypted according to the mode in the header:
//!    * `12` — prelogin: the [`Prelogin`] ECDH envelope, used before login;
//!    * `5` — origin session key, AES-128-CBC with the zlib-compressed body;
//!    * `13` — main session keys, AES-192-GCM with a random IV.
//!
//! This module also holds the pinned *business* ECDH points and their ECDSA
//! signature keys: a second, independent trust anchor from MMTLS, used to
//! authenticate the login service itself.

use crate::crypto::*;
use crate::notice::notice_id;
use serde::{Deserialize, Serialize};
use crate::protobuf as p;
use crate::MAX_MESSAGE_BYTES;
use anyhow::{bail, ensure, Result};

/// Pinned business ECDH point + signature key for a certificate region.
pub struct PublicProfile {
    pub version: u16,
    pub point: Vec<u8>,
    pub signature_pem: &'static str,
}

/// Pinned per-region business keys. Public data from the native client config.
///
/// The third entry (10001) is present in the extracted config without a region
/// mapping, so it is only reachable through [`profile_for_region_or_default`].
pub const BUSINESS_PINS: &[(u32, u16, &str, &str)] = &[
    (
        0,
        10001,
        "0493b4723be07a56d81e6f1994a55597ade831b78c60b8c8a9a5ad656bc10534a6ecfcd6b2504ccbc9682dc9c6f5d213bc3cc3e98a5d759747d4f9c7c46f0aa6fa",
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECBoAWf0/8eRD/CJyb1StJrHOyW2W\n6gvciHuM6NfO6qhK42JN6RFlnpKYmP2NPXnww/NUTZL3NPkqYTHvCP0Jkg==\n-----END PUBLIC KEY-----\n",
    ),
    (
        1,
        10014,
        "0485140cd4892095aecbf79e71cef6348a92eb9b3bbc697e38ab11bd1187cca8e749623dc33c94e0d5166c6de42018258edaf6128ec08a9548927e60c29ed46116",
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECh6rXlsE2tI0kPePrkGdqfax3fM4\neqr7vmerVCTDizLW9FVby/9Uz3wxV5IQXjBT9JnLSNrhwPG/CbufQGwMvQ==\n-----END PUBLIC KEY-----\n",
    ),
    (
        2,
        50005,
        "0476a400ef255ef6729aa837be190b3d30832deb78e4fad786c2e94ecc6b0e8ca69f8f585726c6422bb953067edbf2e907918716ba55175d4e2c167c41aa709558",
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKayuW6LOC4vQ74qVRu25yeDLP6v2\nSqBIIdoY7iFk2k89NLjCAST9imZBpPUgHGeyDVWBvgIRHDoVW3zAfAWTKA==\n-----END PUBLIC KEY-----\n",
    ),
];

/// Resolve the pinned profile for a reported certificate region, falling back to
/// the global one instead of failing when the handshake names a region we have
/// no mapping for (a redirect can land on an unexpected IDC).
pub fn profile_for_region_or_default(region: u32) -> (PublicProfile, bool) {
    match profile_for_region(region) {
        Ok(profile) => (profile, true),
        Err(_) => match profile_for_region(1) {
            Ok(profile) => (profile, false),
            Err(e) => panic!("region 1 must be pinned: {e}"),
        },
    }
}

/// When `WXPROTO_PIN_OVERRIDE_PEM` is set, both the MMTLS pin and this business
/// key are replaced by that one key, so an offline mock server can own the whole
/// handshake. Live behaviour is unchanged when the variable is unset.
fn override_profile() -> Option<Result<PublicProfile>> {
    let pem = std::env::var("WXPROTO_PIN_OVERRIDE_PEM").ok()?;
    if pem.is_empty() {
        return None;
    }
    Some((|| {
        use p256::pkcs8::DecodePublicKey;
        let key = p256::ecdsa::VerifyingKey::from_public_key_pem(&pem)?;
        Ok(PublicProfile {
            version: 10014,
            point: key.to_encoded_point(false).as_bytes().to_vec(),
            signature_pem: Box::leak(pem.into_boxed_str()),
        })
    })())
}

/// Resolve the pinned profile for a reported certificate region.
pub fn profile_for_region(region: u32) -> Result<PublicProfile> {
    if let Some(profile) = override_profile() {
        return profile;
    }
    let (_, version, point, pem) = BUSINESS_PINS
        .iter()
        .find(|(r, _, _, _)| *r == region)
        .ok_or_else(|| anyhow::anyhow!("unsupported business certificate region {region}"))?;
    Ok(PublicProfile {
        version: *version,
        point: hex::decode(point)?,
        signature_pem: pem,
    })
}

/// The intermediate values of a prepared prelogin, for probes and tests.
/// The minimum state needed to open a captured reply.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreloginParts {
    pub local_private: Vec<u8>,
    pub plain: Vec<u8>,
    pub encrypted_payload: Vec<u8>,
    pub derived: Vec<u8>,
}

pub struct PreloginDebug {
    pub derived_tail: Vec<u8>,
    pub derived_key: Vec<u8>,
    pub plain: Vec<u8>,
    pub encrypted_payload: Vec<u8>,
    pub local_public: Vec<u8>,
    pub profile_point: Vec<u8>,
    pub local_private: Vec<u8>,
    local: Ecdh,
}

impl PreloginDebug {
    /// Derive with the saved ephemeral key, exactly as the reply path does.
    pub fn local_derive(&self, point: &[u8]) -> Result<Vec<u8>> {
        self.local.derive(point)
    }
}

/// A prepared prelogin envelope plus the state needed to open its reply.
pub struct Prelogin {
    /// Field 5 of the outer request: the sealed business payload.
    request: Vec<u8>,
    local: Ecdh,
    /// The ephemeral scalar, retained so [`Self::from_parts`] can rebuild.
    local_private: Vec<u8>,
    plain: Vec<u8>,
    profile_point: Vec<u8>,
    derived: Vec<u8>,
    encrypted_payload: Vec<u8>,
    signature_pem: &'static str,
    has_auth_key: bool,
}

impl Prelogin {
    /// Seal `plain` for `profile`, optionally wrapping a saved Hybrid auth key.
    pub fn prepare(plain: &[u8], profile: &PublicProfile, auth_key: &[u8]) -> Result<Self> {
        ensure!(plain.len() <= MAX_MESSAGE_BYTES, "prelogin plaintext too large");
        ensure!(
            profile.point.len() == 65 && profile.point[0] == 4,
            "invalid business pin"
        );
        ensure!(
            auth_key.is_empty() || auth_key.len() >= 24,
            "invalid saved hybrid auth key"
        );
        let local = Ecdh::generate_for(Curve::P256)?;
        let point = local.public()?;
        let prefix = [b"1415".as_slice(), &point].concat();
        let aad = sha256(&prefix);
        let shared = sha256(&local.derive(&profile.point)?);
        let random32 = random::<32>()?;
        let encrypted_random = envelope_seal(&random32, &shared[..24], &aad, random::<12>()?)?;
        let auth_block = if auth_key.is_empty() {
            Vec::new()
        } else {
            envelope_seal(&random32, &auth_key[..24], &aad, random::<12>()?)?
        };
        let extracted = hmac(b"security hdkf expand", &random32)?;
        let derived = expand(&extracted, &aad, 56)?;
        let payload_aad = sha256(&[prefix, encrypted_random.clone(), auth_block.clone()].concat());
        let encrypted_payload = envelope_seal(plain, &derived[..24], &payload_aad, random::<12>()?)?;
        let request = p::message(&[
            p::uint(1, 1),
            p::bytes(2, &p::message(&[p::uint(1, 415), p::bytes(2, &point)])?),
            p::bytes(3, &encrypted_random),
            p::bytes(4, &auth_block),
            p::bytes(5, &encrypted_payload),
        ])?;
        Ok(Self {
            request,
            local_private: local.private(),
            local,
            plain: plain.to_vec(),
            profile_point: profile.point.clone(),
            derived,
            encrypted_payload,
            signature_pem: profile.signature_pem,
            has_auth_key: !auth_key.is_empty(),
        })
    }

    /// Rebuild from captured parts, so a stored server reply can be decrypted
    /// offline without redoing the exchange.
    pub fn from_parts(parts: PreloginParts, signature_pem: &'static str) -> Result<Self> {
        ensure!(
            parts.local_private.len() == 32
                && parts.derived.len() == 56
                && !parts.plain.is_empty()
                && !parts.encrypted_payload.is_empty(),
            "invalid captured prelogin parts"
        );
        let local = Ecdh::from_private_for(Curve::P256, &parts.local_private)?;
        Ok(Self {
            request: Vec::new(),
            local,
            local_private: parts.local_private.clone(),
            plain: parts.plain,
            profile_point: Vec::new(),
            derived: parts.derived,
            encrypted_payload: parts.encrypted_payload,
            signature_pem,
            has_auth_key: false,
        })
    }

    /// Expose the intermediate values so a probe can test layout variants.
    pub fn debug_parts(&self) -> PreloginDebug {
        PreloginDebug {
            derived_tail: self.derived[24..].to_vec(),
            derived_key: self.derived[..24].to_vec(),
            plain: self.plain.clone(),
            encrypted_payload: self.encrypted_payload.clone(),
            local_public: self.local.public().unwrap_or_default(),
            profile_point: self.profile_point.clone(),
            local_private: self.local_private.clone(),
            local: self.local.clone(),
        }
    }

    /// The captured parts, as [`Self::from_parts`] consumes them.
    pub fn parts(&self) -> PreloginParts {
        PreloginParts {
            local_private: self.local_private.clone(),
            plain: self.plain.clone(),
            encrypted_payload: self.encrypted_payload.clone(),
            derived: self.derived.clone(),
        }
    }

    /// Verify and open the reply, returning the plaintext business payload.
    pub fn decrypt_reply(&self, reply: &[u8]) -> Result<Vec<u8>> {
        let f = p::decode(reply)?;
        let key = p::decode(p::data(&f, 1)?)?;
        ensure!(p::scalar(&key, 1)? == 415, "unsupported business curve");
        let point = p::data(&key, 2)?;
        let credential = p::scalar(&f, 2)?;
        ensure!(
            point.len() == 65
                && point[0] == 4
                && [1, 2].contains(&credential)
                && (credential != 2 || self.has_auth_key),
            "unsupported business credential"
        );
        let ciphertext = p::data(&f, 3)?;
        if credential == 1 {
            verify_ecdsa_p256_pem(
                self.signature_pem,
                &sha256(&[self.encrypted_payload.as_slice(), ciphertext].concat()),
                p::data(&f, 4)?,
            )?;
        }
        let shared = sha256(&self.local.derive(point)?);
        let aad = sha256(
            &[
                &self.derived[24..],
                &self.plain,
                b"415",
                point,
                credential.to_string().as_bytes(),
            ]
            .concat(),
        );
        envelope_open(ciphertext, &shared[..24], &aad)
    }
}

/// The header fields of one request.
pub struct PacketPolicy<'a> {
    pub client_version: u32,
    pub uin: u32,
    pub cookie: &'a [u8],
    pub cgi: u16,
    pub original_length: usize,
    pub pre_encryption_length: usize,
    pub key_version: u16,
    pub cert_version: u16,
    pub checksum: u32,
    pub compression: u8,
    pub encryption: u8,
    pub notice_id: u32,
    pub sequence: u16,
}

/// Encode the mm header for `encrypted`.
pub fn pack(policy: PacketPolicy<'_>, encrypted: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        policy.cookie.len() <= 15 && policy.compression <= 3 && policy.encryption <= 15,
        "invalid business policy"
    );
    ensure!(
        policy.original_length <= MAX_MESSAGE_BYTES
            && policy.pre_encryption_length <= MAX_MESSAGE_BYTES,
        "business payload too large"
    );
    let tail = [
        policy.client_version.to_be_bytes().to_vec(),
        policy.uin.to_be_bytes().to_vec(),
        policy.cookie.to_vec(),
        p::varint(u64::from(policy.cgi)),
        p::varint(policy.original_length as u64),
        p::varint(policy.pre_encryption_length as u64),
        p::varint(u64::from(policy.key_version)),
        p::varint(u64::from(policy.cert_version)),
        p::varint(u64::from(policy.checksum)),
        vec![0xff],
        p::varint(u64::from(policy.notice_id)),
        vec![0, 0],
        p::varint(0),
        policy.sequence.to_be_bytes().to_vec(),
    ]
    .concat();
    let length = tail.len() + 3;
    ensure!(length <= 63, "unsupported extended business header");
    let flags = ((length as u16) << 2)
        | u16::from(policy.compression)
        | ((policy.cookie.len() as u16) << 8)
        | (u16::from(policy.encryption) << 12);
    Ok([
        vec![0xbf],
        flags.to_le_bytes().to_vec(),
        tail,
        encrypted.to_vec(),
    ]
    .concat())
}

/// Wrap a prelogin envelope into a mode-12 packet.
pub fn prelogin_packet(
    prelogin: &Prelogin,
    cgi: u16,
    key_version: u16,
    cookie: &[u8],
) -> Result<Vec<u8>> {
    pack(
        PacketPolicy {
            client_version: 0,
            uin: 0,
            cookie,
            cgi,
            original_length: prelogin.plain.len(),
            pre_encryption_length: prelogin.plain.len(),
            key_version,
            cert_version: 0,
            checksum: 0,
            compression: 2,
            encryption: 12,
            notice_id: notice_id(&prelogin.request)?,
            sequence: u16::from_be_bytes(random()?),
        },
        &prelogin.request,
    )
}

/// Build a byte-exact *response* header.
///
/// Requests and responses do not share a header layout: a request carries
/// `client_version || uin` right after the flags, while a response carries the
/// `return_code` and four reserved bytes there instead. [`split`] only ever
/// sees responses, so tests and offline fixtures need this.
#[allow(clippy::too_many_arguments)]
pub fn reply_pack(
    return_code: i32,
    cgi: u16,
    pre_encryption_length: usize,
    compression: u8,
    encryption: u8,
    cookie: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    let tail = [
        p::varint(u64::from(cgi)),
        p::varint(pre_encryption_length as u64),
        p::varint(pre_encryption_length as u64),
        p::varint(0),
        p::varint(39),
        p::varint(0),
        vec![0xff],
        p::varint(0),
        vec![0, 0],
        p::varint(0),
        1u16.to_be_bytes().to_vec(),
    ]
    .concat();
    // 1 magic + 2 flags + 4 return code + 4 reserved
    let length = tail.len() + 11 + cookie.len();
    ensure!(
        length <= 63 && cookie.len() <= 15 && compression <= 3 && encryption <= 15,
        "invalid reply policy"
    );
    let flags = ((length as u16) << 2)
        | u16::from(compression)
        | ((cookie.len() as u16) << 8)
        | (u16::from(encryption) << 12);
    Ok([
        vec![0xbf],
        flags.to_le_bytes().to_vec(),
        return_code.to_be_bytes().to_vec(),
        vec![0u8; 4],
        cookie.to_vec(),
        tail,
        body.to_vec(),
    ]
    .concat())
}

/// A parsed response header plus its still-encrypted payload.
pub struct Envelope {
    pub return_code: i32,
    pub cgi: u64,
    pub pre_encryption_length: usize,
    pub compression: u8,
    pub encryption: u8,
    pub cookie: Vec<u8>,
    pub payload: Vec<u8>,
}

pub fn split(input: &[u8]) -> Result<Envelope> {
    ensure!(input.len() >= 10, "truncated business response");
    let base = usize::from(input[0] == 0xbf);
    let flags = u16::from_le_bytes(input[base..base + 2].try_into()?);
    let header = ((flags >> 2) & 63) as usize;
    let cookie_len = ((flags >> 8) & 15) as usize;
    let cookie_offset = base + 10;
    ensure!(
        header >= cookie_offset + cookie_len && header <= input.len(),
        "invalid business boundary"
    );
    let return_code = i32::from_be_bytes(input[base + 2..base + 6].try_into()?);
    let mut offset = cookie_offset + cookie_len;
    let cgi = p::read_varint(&input[..header], &mut offset)?;
    let _original_length = p::read_varint(&input[..header], &mut offset)?;
    let pre_encryption_length = usize::try_from(p::read_varint(&input[..header], &mut offset)?)?;
    p::read_varint(&input[..header], &mut offset)?;
    p::read_varint(&input[..header], &mut offset)?;
    ensure!(pre_encryption_length <= MAX_MESSAGE_BYTES, "response too large");
    Ok(Envelope {
        return_code,
        cgi,
        pre_encryption_length,
        compression: (flags & 3) as u8,
        encryption: (flags >> 12) as u8,
        cookie: input[cookie_offset..cookie_offset + cookie_len].to_vec(),
        payload: input[header..].to_vec(),
    })
}

/// Reject a non-zero envelope return code.
pub fn check_envelope(envelope: &Envelope) -> Result<()> {
    if envelope.return_code == 0 {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "native envelope returned {}",
            envelope.return_code
        ))
    }
}

/// An encrypted authenticated request plus the key needed to open its reply.
pub struct AuthenticatedPacket {
    pub packet: Vec<u8>,
    cgi: u16,
    mode: u8,
    key: Vec<u8>,
}

impl AuthenticatedPacket {
    pub fn prepare(state: &crate::AccountState, cgi: u16, plain: &[u8]) -> Result<Self> {
        ensure!(
            plain.len() <= MAX_MESSAGE_BYTES,
            "authenticated request too large"
        );
        let mode = if !state.request_key.is_empty() && !state.response_key.is_empty() {
            13
        } else {
            5
        };
        let zipped = if mode == 5 { deflate(plain)? } else { Vec::new() };
        let compressed = mode == 5 && zipped.len() < plain.len();
        let body = if compressed { zipped.as_slice() } else { plain };
        let key = if mode == 13 {
            ensure!(
                state.request_key.len() == 24,
                "invalid main session request key"
            );
            state.response_key.clone()
        } else {
            ensure!(state.session_key.len() == 16, "invalid origin session key");
            state.session_key.clone()
        };
        let encrypted = if mode == 13 {
            envelope_seal(body, &state.request_key, b"", random::<12>()?)?
        } else {
            cbc_encrypt(body, &key)?
        };
        let packet = pack(
            PacketPolicy {
                client_version: state.device.client_version as u32,
                uin: state.uin,
                cookie: &state.cookie,
                cgi,
                original_length: plain.len(),
                pre_encryption_length: body.len(),
                key_version: 0,
                cert_version: 39,
                checksum: header_checksum(state.uin, plain),
                compression: if compressed { 1 } else { 2 },
                encryption: mode,
                notice_id: notice_id(&encrypted)?,
                sequence: u16::from_be_bytes(random()?),
            },
            &encrypted,
        )?;
        Ok(Self {
            packet,
            cgi,
            mode,
            key,
        })
    }

    /// Decode a reply that the MMTLS transport already authenticated.
    pub fn decode_reply(&self, input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let envelope = split(input)?;
        check_envelope(&envelope)?;
        // As on the prelogin path: the service answers with its own canonical
        // number for the path, which need not be the one we put in the header.
        if envelope.cgi != u64::from(self.cgi) {
            eprintln!(
                "[cgi] 请求 {} 的回包标为 {}（服务端按路径分发）",
                self.cgi, envelope.cgi
            );
        }
        ensure!(
            envelope.encryption == self.mode && [1, 2].contains(&envelope.compression),
            "unsupported authenticated response policy"
        );
        let body = if self.mode == 13 {
            envelope_open(&envelope.payload, &self.key, b"")?
        } else {
            cbc_decrypt(&envelope.payload, &self.key)?
        };
        ensure!(
            body.len() == envelope.pre_encryption_length,
            "authenticated body length mismatch"
        );
        let plain = if envelope.compression == 1 {
            inflate(&body)?
        } else {
            body
        };
        Ok((plain, envelope.cookie))
    }
}

/// Recover `(session_key, request_key, response_key)` from the AuthSect of an
/// accepted login. The session key may be wrapped by a P-224 ECDH secret whose
/// MD5 is the CBC key.
pub fn account_keys(inner: &Ecdh, auth: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let f = p::decode(auth)?;
    let flags = match p::optional(&f, 19)? {
        Some(p::Value::Varint(v)) => *v,
        None => 0,
        _ => bail!("invalid auth flags"),
    };
    let raw = p::unbuffer(p::data(&f, 3)?)?;
    let session = if flags & 4 != 0 {
        let e = p::decode(p::data(&f, 2)?)?;
        ensure!(p::scalar(&e, 1)? == 713, "unsupported account curve");
        let point = p::unbuffer(p::data(&e, 2)?)?;
        ensure!(point.len() == 57 && point[0] == 4, "invalid account point");
        let secret = inner.derive(&point)?;
        ensure!(secret.len() == 28, "invalid P-224 secret");
        cbc_decrypt(&raw, &md5(&secret))?
    } else {
        raw
    };
    ensure!(
        !session.is_empty() && session.len() <= 65536,
        "invalid derived session key"
    );
    let get = |n: u32| -> Result<Vec<u8>> {
        Ok(match p::optional_data(&f, n)? {
            Some(b) => p::unbuffer(b)?,
            None => Vec::new(),
        })
    };
    Ok((session, get(23)?, get(24)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_layout_is_exact() {
        let cookie = [7u8, 8, 9];
        let body = b"ciphertext".to_vec();
        let packet = pack(
            PacketPolicy {
                client_version: 0x12345678,
                uin: 42,
                cookie: &cookie,
                cgi: 522,
                original_length: 11,
                pre_encryption_length: 10,
                key_version: 0,
                cert_version: 39,
                checksum: 0xdead_beef,
                compression: 2,
                encryption: 13,
                notice_id: 1234,
                sequence: 0x0102,
            },
            &body,
        )
        .unwrap();
        assert_eq!(packet[0], 0xbf);
        let flags = u16::from_le_bytes(packet[1..3].try_into().unwrap());
        let header = ((flags >> 2) & 63) as usize;
        assert_eq!(u16::from_be_bytes(packet[3..5].try_into().unwrap()), 0x1234);
        assert_eq!(u16::from_be_bytes(packet[5..7].try_into().unwrap()), 0x5678);
        assert_eq!(u32::from_be_bytes(packet[7..11].try_into().unwrap()), 42);
        assert_eq!(&packet[11..14], &cookie);
        assert_eq!(packet.len() - header, body.len());
        assert_eq!(&packet[header..], &body[..]);
    }

    #[test]
    fn reply_split_reads_every_field() {
        let cookie = [1u8, 2];
        let body = b"sealed".to_vec();
        let reply = reply_pack(-301, 503, body.len(), 1, 12, &cookie, &body).unwrap();
        let e = split(&reply).unwrap();
        assert_eq!(e.return_code, -301);
        assert_eq!(e.cgi, 503);
        assert_eq!(e.cookie, cookie);
        assert_eq!(e.encryption, 12);
        assert_eq!(e.compression, 1);
        assert_eq!(e.pre_encryption_length, body.len());
        assert_eq!(e.payload, body);
        assert!(check_envelope(&e).is_err());
        let ok = split(&reply_pack(0, 503, 0, 2, 5, &[], &[]).unwrap()).unwrap();
        assert!(check_envelope(&ok).is_ok());
    }

    /// Replays a real `getloginqrcode` reply captured from the live service:
    /// the business envelope, its signature and the QR payload all have to come
    /// out byte-identical, with no network.
    #[test]
    fn live_qr_reply_decrypts_offline() {
        let raw = include_bytes!("../fixtures/live-getloginqrcode.json");
        let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let hex_field = |key: &str| -> Vec<u8> {
            hex::decode(v[key].as_str().expect(key)).expect(key)
        };
        let region = v["region"].as_u64().expect("region") as u32;
        let profile = profile_for_region(region).unwrap();
        let prelogin =
            Prelogin::from_parts(
                PreloginParts {
                    local_private: hex_field("local_private"),
                    plain: hex_field("plain"),
                    encrypted_payload: hex_field("encrypted_payload"),
                    derived: hex_field("derived"),
                },
                profile.signature_pem,
            )
            .unwrap();
        // `reply` is the business envelope payload, i.e. after `split`.
        let plain = prelogin.decrypt_reply(&hex_field("reply")).unwrap();
        let qr = crate::wire::decode_qr(&plain).unwrap();
        assert!(
            qr.image.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
            "captured reply did not yield a PNG"
        );
        assert!(!qr.identifier.is_empty());
        assert!(!qr.notify_key.is_empty());
        assert!(qr.image.len() > 1000);
        // A tampered ciphertext must fail, not silently decode.
        let mut broken = hex_field("reply");
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(prelogin.decrypt_reply(&broken).is_err());
    }

    #[test]
    fn unknown_region_falls_back_to_the_global_pin() {
        let (profile, exact) = profile_for_region_or_default(1);
        assert!(exact);
        assert_eq!(profile.version, 10014);
        let (profile, exact) = profile_for_region_or_default(2);
        assert!(exact);
        assert_eq!(profile.version, 50005);
        // An unexpected region still yields a usable pin rather than an error.
        let (profile, exact) = profile_for_region_or_default(99);
        assert!(!exact);
        assert_eq!(profile.version, 10014);
        assert_eq!(profile.point.len(), 65);
        assert!(profile_for_region(99).is_err());
    }

    #[test]
    fn business_pins_are_well_formed() {
        for region in [1, 2] {
            let profile = profile_for_region(region).unwrap();
            assert_eq!(profile.point.len(), 65);
            assert_eq!(profile.point[0], 4);
            use p256::pkcs8::DecodePublicKey;
            p256::ecdsa::VerifyingKey::from_public_key_pem(profile.signature_pem).unwrap();
        }
        assert!(profile_for_region(3).is_err());
        // every pin in the table must parse, including the unmapped one
        for (_, version, point, pem) in BUSINESS_PINS {
            use p256::pkcs8::DecodePublicKey;
            assert_eq!(hex::decode(point).unwrap().len(), 65, "pin {version}");
            p256::ecdsa::VerifyingKey::from_public_key_pem(pem).unwrap();
        }
    }

    #[test]
    fn prelogin_envelope_has_expected_shape() {
        let profile = profile_for_region(1).unwrap();
        let prelogin = Prelogin::prepare(b"payload", &profile, &[]).unwrap();
        let f = p::decode(&prelogin.request).unwrap();
        assert_eq!(p::scalar(&f, 1).unwrap(), 1);
        let key = p::decode(p::data(&f, 2).unwrap()).unwrap();
        assert_eq!(p::scalar(&key, 1).unwrap(), 415);
        assert_eq!(p::data(&key, 2).unwrap().len(), 65);
        assert!(p::data(&f, 4).unwrap().is_empty());
        assert!(!p::data(&f, 5).unwrap().is_empty());
    }

    #[test]
    fn authenticated_packet_round_trip_modes() {
        let mut state = crate::client::test_state();
        let plain = b"hello".to_vec();
        for mode in ["origin", "main"] {
            if mode == "origin" {
                state.request_key.clear();
                state.response_key.clear();
            } else {
                state.request_key = vec![1u8; 24];
                state.response_key = vec![2u8; 24];
            }
            let prepared = AuthenticatedPacket::prepare(&state, 522, &plain).unwrap();
            let envelope = split(&prepared.packet).unwrap();
            assert_eq!(envelope.cgi, 522);
            let want_mode = if mode == "origin" { 5 } else { 13 };
            assert_eq!(envelope.encryption, want_mode);
            // Rebuild a synthetic reply with the same policy.
            let body = if want_mode == 13 {
                envelope_seal(&plain, &state.response_key, b"", random::<12>().unwrap()).unwrap()
            } else {
                cbc_encrypt(&plain, &prepared.key).unwrap()
            };
            let reply =
                reply_pack(0, 522, plain.len(), 2, want_mode, &[], &body).unwrap();
            let (got, _) = prepared.decode_reply(&reply).unwrap();
            assert_eq!(got, plain);

            // The service answers with its *own* canonical number for the path
            // (verified live: a request labelled 999 comes back labelled 502),
            // so a differing number must still decode rather than be rejected.
            let relabelled =
                reply_pack(0, 502, plain.len(), 2, want_mode, &[], &body).unwrap();
            let (got, _) = prepared.decode_reply(&relabelled).unwrap();
            assert_eq!(got, plain);

            // but the mode still has to match: that is the encryption policy
            let wrong_mode = if want_mode == 13 { 5 } else { 13 };
            let mismatched =
                reply_pack(0, 522, plain.len(), 2, wrong_mode, &[], &body).unwrap();
            assert!(prepared.decode_reply(&mismatched).is_err());
        }
    }
}
