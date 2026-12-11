//! An offline mock of the WeChat native service, so the whole post-login path
//! runs over real sockets with no phone and no internet.
//!
//! One listener on `127.0.0.1:80` answers both carriers: a first byte of `0x16`
//! is an MMTLS handshake (long link), a `P` is a plaintext HTTP short link. The
//! mock speaks the record layer, both envelope modes and the reply payloads for
//! getloginqrcode / checkloginqrcode / secmanualauth / secautoauth / newsync /
//! newsendmsg.
//!
//! The pinned server secret is overridden via `WXPROTO_PIN_OVERRIDE_PEM`, which
//! is what lets the mock sign with a key it actually owns.

use std::sync::{Arc, Mutex};

use anyhow::{ensure, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wxproto::business::{reply_pack, split};
use wxproto::crypto::{
    cbc_decrypt, cbc_encrypt, envelope_open, envelope_seal, expand, hmac, inflate, md5, random,
    sha256, Ecdh, Curve,
};
use wxproto::mmtls::{
    derive_handshake_secret, frame, open_record, pack_longlink, section, seal, sized, traffic,
    unpack_longlink, Cursor, Record, VERSION,
};
use wxproto::protobuf as p;

/// The MMTLS/short-link carrier.
pub const PORT: u16 = 80;
/// The CDN carrier the client uses.
pub const CDN_PORT: u16 = 443;
pub const OWN_USERNAME: &str = "wxid_mock_self";
pub const PEER: &str = "wxid_mock_peer";
pub const FRIEND: &str = "wxid_mock_friend";
pub const ROOM: &str = "12345678@chatroom";
pub const UIN: u32 = 0x1234_5678;
pub const SESSION_KEY_LEN: usize = 16;

fn p256_public_point(key: &p256::SecretKey) -> Result<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    Ok(key.public_key().to_encoded_point(false).as_bytes().to_vec())
}

fn p256_shared_x(key: &p256::SecretKey, point: &[u8]) -> Result<Vec<u8>> {
    let peer = p256::PublicKey::from_sec1_bytes(point)?;
    let shared = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
    Ok(shared.raw_secret_bytes().to_vec())
}

#[derive(Default)]
pub struct State {
    pub access_psk: Option<Vec<u8>>,
    pub session_key: Option<Vec<u8>>,
    pub identifier: Vec<u8>,
    pub notify_key: Vec<u8>,
    pub poll_calls: usize,
    pub sync_calls: usize,
    pub cdn_auth_key: Vec<u8>,
    /// How many `/uploadv3` bodies the CDN carrier answered.
    pub cdn_uploads: usize,
    pub auth_calls: usize,
    pub lan_uploads: usize,
    /// What the mock saw the client send, for the test to assert on.
    pub sent_text: Vec<String>,
    /// How many `uploadmsgimg` and `uploadvoice` calls arrived.
    pub sent_images: usize,
    pub sent_voices: usize,
    pub sent_videos: usize,
    pub heartbeats: usize,
    pub renewals: usize,
    /// Challenge requests to refuse before answering one, so the retry on a
    /// start-up failure is exercised.
    pub qr_budget: u32,
    /// Renewals to refuse before accepting one, so the escalation to a push
    /// confirmation gets exercised.
    pub renew_budget: u32,
    /// How many times the sent text still has to be echoed: the post-send
    /// round-trip sync eats the first one, so the loop needs a second.
    pub echo_budget: u32,
    /// Set when a renewal succeeded, and the session key it carried forward.
    pub renewed_ok: bool,
    pub renewed_key: Vec<u8>,
}

pub struct Mock {
    /// Long-term P-256 key; its PEM is pinned by the test.
    pub longterm: p256::SecretKey,
    pub longterm_pem: String,
    pub state: Mutex<State>,
}

impl Mock {
    pub fn new() -> Result<Self> {
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        let longterm = p256::SecretKey::random(&mut rand_core::OsRng);
        let longterm_pem = longterm.public_key().to_public_key_pem(LineEnding::LF)?;
        Ok(Self {
            longterm,
            longterm_pem,
            state: Mutex::new(State {
                cdn_auth_key: vec![0x5au8; 16],
                echo_budget: 2,
                renew_budget: 1, // the first renewal is refused: escalates to a push
                qr_budget: 1,    // the first challenge request is refused: the retry recovers
                ..Default::default()
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// transport plumbing
// ---------------------------------------------------------------------------

async fn read_record(stream: &mut TcpStream) -> Result<Record> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let n = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body).await?;
    Ok(Record { header, body })
}

async fn read_http(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    let header_end;
    loop {
        ensure!(stream.read(&mut byte).await? == 1, "http closed early");
        raw.push(byte[0]);
        if raw.len() >= 4 && &raw[raw.len() - 4..] == b"\r\n\r\n" {
            header_end = raw.len();
            break;
        }
        ensure!(raw.len() < 8192, "oversized http headers");
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .context("no content-length")?;
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_http_ok(stream: &mut TcpStream, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

fn parse_client_hello(body: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut top = Cursor::new(body);
    let mut hello = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(
        // mirrors the builder: 01 | version LE | 01 | 0xc02b BE | random | time
        hello.uint(1)? == 1
            && hello.take(2)? == VERSION.to_le_bytes()
            && hello.uint(1)? == 1
            && hello.uint(2)? == 0xc02b,
        "unexpected client hello"
    );
    hello.take(32)?;
    hello.take(4)?;
    // the hello wraps one extension block: 01 | section(extension)
    let mut wrapper = Cursor::new(hello.sized(4)?);
    hello.end()?;
    ensure!(wrapper.uint(1)? == 1, "expected one extension block");
    let mut inner = Cursor::new(wrapper.sized(4)?);
    wrapper.end()?;
    ensure!(inner.uint(2)? == 0x0010, "no key share extension");
    let count = inner.uint(1)?;
    ensure!(count == 2, "expected two offers");
    for _ in 0..count {
        let mut share = Cursor::new(inner.sized(4)?);
        let key_id = share.uint(4)?;
        let point = share.sized(2)?.to_vec();
        share.end()?;
        if key_id == 5 {
            ensure!(point.len() == 65 && point[0] == 4, "bad client point");
            return Ok((body.to_vec(), point));
        }
    }
    anyhow::bail!("client did not offer key 5")
}

// ---------------------------------------------------------------------------
// long link
// ---------------------------------------------------------------------------

async fn serve_handshake(stream: &mut TcpStream, mock: &Arc<Mock>) -> Result<()> {
    let hello = read_record(stream).await?;
    ensure!(hello.header[0] == 0x16, "expected a client hello");
    let (hello_body, client_point) = parse_client_hello(&hello.body)?;

    let server_eph = Ecdh::generate_for(Curve::P256)?;
    let server_point = server_eph.public()?;
    let ext = section(
        &[
            vec![2],
            section(
                &[
                    0x0011u16.to_be_bytes().to_vec(),
                    5u32.to_be_bytes().to_vec(),
                    sized(&server_point)?,
                ]
                .concat(),
            ),
            section(
                &[
                    0x0013u16.to_be_bytes().to_vec(),
                    1u32.to_be_bytes().to_vec(),
                    5u32.to_be_bytes().to_vec(),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let server_hello_body = section(
        &[
            vec![2],
            VERSION.to_le_bytes().to_vec(),
            0xc02b_u16.to_be_bytes().to_vec(),
            random::<32>()?.to_vec(),
            // the reader takes the extension list directly: count | entries
            ext,
        ]
        .concat(),
    );
    let mut transcript = [hello_body.clone(), server_hello_body.clone()].concat();

    // ECDH with the client against the *long-term* key, so the prelogin envelope
    // and the reply signature are consistent with the pin the client holds.
    // the ephemeral key, because that is the point the client was offered
    let shared_x = server_eph.derive(&client_point)?;
    let secret = derive_handshake_secret(&shared_x)?;
    let handshake = traffic(&secret, "handshake key expansion", &transcript)?;
    stream.write_all(&frame(0x16, &server_hello_body)?).await?;

    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let signing = SigningKey::from(&mock.longterm);
    // the client verifies over sha256(transcript), so hash it once more
    let signature: Signature = signing.sign(&sha256(&transcript));
    let signature_body = section(&[vec![0x0f], sized(signature.to_der().as_bytes())?].concat());
    stream
        .write_all(&seal(
            0x16,
            &signature_body,
            &handshake.server_key,
            &handshake.server_iv,
            1,
        )?)
        .await?;
    transcript.extend_from_slice(&signature_body);

    let ticket_entry = section(
        &[
            vec![1],
            3600u32.to_be_bytes().to_vec(),
            sized(&[])?,
            0u32.to_be_bytes().to_vec(),
            sized(&random::<12>()?)?,
            sized(b"opaque-ticket")?,
        ]
        .concat(),
    );
    let ticket_body = section(&[vec![4], vec![1], ticket_entry].concat());
    let access_psk = expand(
        &secret,
        &[b"PSK_ACCESS".as_slice(), &sha256(&transcript)].concat(),
        32,
    )?;
    stream
        .write_all(&seal(
            0x16,
            &ticket_body,
            &handshake.server_key,
            &handshake.server_iv,
            2,
        )?)
        .await?;
    transcript.extend_from_slice(&ticket_body);

    let finish = hmac(
        &expand(&secret, b"server finished", 32)?,
        &sha256(&transcript),
    )?;
    let finish_body = section(&[vec![0x14], sized(&finish)?].concat());
    stream
        .write_all(&seal(
            0x16,
            &finish_body,
            &handshake.server_key,
            &handshake.server_iv,
            3,
        )?)
        .await?;

    // the client's Finished, then its NOOP
    let client_finish = read_record(stream).await?;
    ensure!(client_finish.header[0] == 0x16, "expected a client finished");
    open_record(
        &client_finish,
        &handshake.client_key,
        &handshake.client_iv,
        1,
    )?;

    let expanded = expand(
        &secret,
        &[b"expanded secret".as_slice(), &sha256(&transcript)].concat(),
        32,
    )?;
    let app = traffic(&expanded, "application data key expansion", &transcript)?;
    let noop = read_record(stream).await?;
    let noop = unpack_longlink(&open_record(&noop, &app.client_key, &app.client_iv, 2)?)?;
    ensure!(
        noop.command == 6 && noop.sequence == u32::MAX && noop.payload.is_empty(),
        "expected a NOOP"
    );
    stream
        .write_all(&seal(
            0x17,
            // the reply command is the conventional 1e9 + cgi
            &pack_longlink(0x3b9a_ca06, u32::MAX, &[])?,
            &app.server_key,
            &app.server_iv,
            4,
        )?)
        .await?;

    mock.state.lock().unwrap().access_psk = Some(access_psk);
    Ok(())
}

// ---------------------------------------------------------------------------
// short link
// ---------------------------------------------------------------------------

async fn serve_short_link(body: &[u8], mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let access_psk = mock
        .state
        .lock()
        .unwrap()
        .access_psk
        .clone()
        .context("short link before a handshake")?;

    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < body.len() {
        ensure!(body.len() - offset >= 5, "truncated early data");
        let header: [u8; 5] = body[offset..offset + 5].try_into()?;
        let n = u16::from_be_bytes([header[3], header[4]]) as usize;
        ensure!(body.len() - offset - 5 >= n, "truncated early record");
        records.push(Record {
            header,
            body: body[offset + 5..offset + 5 + n].to_vec(),
        });
        offset += 5 + n;
    }
    ensure!(
        records.len() >= 3 && records[0].header[0] == 0x19 && records[1].header[0] == 0x19,
        "unexpected early data"
    );
    let hello = records[0].body.clone();
    let keys = expand(
        &access_psk,
        &[b"early data key expansion".as_slice(), &sha256(&hello)].concat(),
        28,
    )?;
    let (key, iv) = (keys[..16].to_vec(), keys[16..].to_vec());
    let extensions = open_record(&records[1], &key, &iv, 1)?;
    let mut route = Vec::new();
    for (index, record) in records[2..].iter().enumerate() {
        // the trailing alert record is not part of the payload
        if record.header[0] != 0x17 {
            continue;
        }
        route.extend(open_record(record, &key, &iv, index as u64 + 2)?);
    }

    let mut top = Cursor::new(&route);
    let mut inner = Cursor::new(top.sized(4)?);
    top.end()?;
    let path = String::from_utf8(inner.sized(2)?.to_vec())?;
    let _host = inner.sized(2)?;
    let payload = inner.sized(4)?.to_vec();
    inner.end()?;

    let reply = answer(&path, &payload, mock)?;

    let server_hello_body = section(
        &[
            vec![2],
            VERSION.to_le_bytes().to_vec(),
            0xa8_u16.to_be_bytes().to_vec(),
            random::<32>()?.to_vec(),
            section(&[0u8]),
        ]
        .concat(),
    );
    let transcript = [hello, extensions, server_hello_body.clone()].concat();
    let hk = expand(
        &access_psk,
        &[b"handshake key expansion".as_slice(), &sha256(&transcript)].concat(),
        28,
    )?;
    let (hkey, hiv) = (hk[..16].to_vec(), hk[16..].to_vec());
    let finish = hmac(
        &expand(&access_psk, b"server finished", 32)?,
        &sha256(&transcript),
    )?;
    let finish_body = section(&[vec![0x14], sized(&finish)?].concat());

    let mut wire = frame(0x16, &server_hello_body)?;
    wire.extend(seal(0x16, &finish_body, &hkey, &hiv, 1)?);
    let mut sequence = 2u64;
    for chunk in reply.chunks(60_000) {
        wire.extend(seal(0x17, chunk, &hkey, &hiv, sequence)?);
        sequence += 1;
    }
    wire.extend(seal(0x15, &section(&[0, 1, 1]), &hkey, &hiv, sequence)?);
    Ok(wire)
}

/// The CDN carrier: plaintext HTTP on 443 with a sorted key/value body.
/// Replies `retcode = 0` plus a stable `fileid`, echoing the range back.
async fn serve_cdn(stream: &mut TcpStream, mock: &Arc<Mock>) -> Result<()> {
    mock.state.lock().unwrap().cdn_uploads += 1;
    let body = read_http(stream).await?;
    let mut fields = std::collections::BTreeMap::new();
    let mut offset = 0usize;
    while offset < body.len() {
        let read_one = |offset: &mut usize| -> Result<Vec<u8>> {
            ensure!(body.len() - *offset >= 4, "truncated cdn field");
            let n = u32::from_be_bytes(body[*offset..*offset + 4].try_into()?) as usize;
            *offset += 4;
            ensure!(body.len() - *offset >= n, "truncated cdn value");
            let value = body[*offset..*offset + n].to_vec();
            *offset += n;
            Ok(value)
        };
        let key = String::from_utf8(read_one(&mut offset)?)?;
        let value = read_one(&mut offset)?;
        fields.insert(key, value);
    }
    ensure!(!fields.is_empty(), "empty cdn body");

    let mut reply = std::collections::BTreeMap::new();
    reply.insert("retcode".to_string(), b"0".to_vec());
    reply.insert(
        "seq".to_string(),
        fields.get("seq").cloned().unwrap_or_else(|| b"1".to_vec()),
    );
    for key in ["rangestart", "rangeend"] {
        if let Some(v) = fields.get(key) {
            reply.insert(key.to_string(), v.clone());
        }
    }
    reply.insert("fileid".to_string(), b"@mock-cdn-file".to_vec());
    let mut out = Vec::new();
    for (k, v) in &reply {
        out.extend((k.len() as u32).to_be_bytes());
        out.extend(k.as_bytes());
        out.extend((v.len() as u32).to_be_bytes());
        out.extend(v);
    }
    write_http_ok(stream, &out).await
}

/// Bind both carriers on loopback and serve until the handles are dropped.
pub async fn start(mock: Arc<Mock>) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", PORT)).await?;
    let cdn_listener = TcpListener::bind(("127.0.0.1", CDN_PORT)).await?;
    let serving = {
        let mock = mock.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    // A client closing abruptly surfaces here; the listener has
                    // to keep serving instead of exiting.
                    Err(_) => continue,
                };
                let mock = mock.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    if stream.peek(&mut first).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let result = if first[0] == 0x16 {
                        serve_handshake(&mut stream, &mock).await
                    } else {
                        match read_http(&mut stream).await {
                            Ok(body) => match serve_short_link(&body, &mock).await {
                                Ok(wire) => write_http_ok(&mut stream, &wire).await,
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        }
                    };
                    if let Err(e) = result {
                        eprintln!("mock: {e:#}");
                    }
                });
            }
        })
    };
    let serving_cdn = {
        let mock = mock.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match cdn_listener.accept().await {
                    Ok(pair) => pair,
                    // A client closing abruptly surfaces here; the listener has
                    // to keep serving instead of exiting.
                    Err(_) => continue,
                };
                let mock = mock.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_cdn(&mut stream, &mock).await {
                        eprintln!("mock cdn: {e:#}");
                    }
                });
            }
        })
    };
    Ok((serving, serving_cdn))
}

// ---------------------------------------------------------------------------
// request dispatch
// ---------------------------------------------------------------------------

fn answer(path: &str, request: &[u8], mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let envelope = split(request)?;
    let cgi = u16::try_from(envelope.cgi)?;
    eprintln!("mock: answering cgi {cgi} path {path}");
    match cgi {
        // prelogin envelope, mode 12
        502 | 503 | 252 | 22312 | 654 | 763 => {
            let (plain, ctx) = open_prelogin(request, mock)?;
            eprintln!("mock: prelogin cgi {cgi}");
            let reply_plain = match cgi {
                502 => {
                    let mut guard = mock.state.lock().unwrap();
                    if guard.qr_budget > 0 {
                        guard.qr_budget -= 1;
                        // a refusal, not a transport failure: start_qr_login errors
                        p::message(&[
                            p::bytes(1, &p::message(&[p::int32(1, -5)])?),
                            p::uint(2, 0),
                        ])?
                    } else {
                        drop(guard);
                        qr_reply(mock)?
                    }
                }
                // secautoauth: a renewal that keeps the existing session keys
                // (mask without bit 1) - the shape a second start of the binary
                // hits. Like a manual auth it arrives on the *prelogin* envelope,
                // so it belongs here and not with the authenticated CGIs.
                763 => {
                    let mut guard = mock.state.lock().unwrap();
                    guard.renewals += 1;
                    if guard.renew_budget > 0 {
                        guard.renew_budget -= 1;
                        // A refusal, not an error: the client should escalate.
                        p::message(&[
                            p::bytes(1, &p::message(&[p::int32(1, -10087)])?),
                            p::uint(2, 0),
                        ])?
                    } else {
                        drop(guard);
                        renew_reply(&plain, mock)?
                    }
                }
                // pushloginurl: an identifier plus a notify key, no QR image. The
                // key has to become the mock's own, or the poll it answers is
                // sealed under a key the client does not have.
                654 => {
                    let key = vec![0x33u8; 16];
                    mock.state.lock().unwrap().notify_key = key.clone();
                    p::message(&[
                        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
                        p::bytes(2, &[0x5au8; 20]),
                        p::bytes(3, &key),
                    ])?
                }
                503 => poll_reply(mock)?,
                22312 => {
                    mock.state.lock().unwrap().lan_uploads += 1;
                    // The live shape: ret and an SKString token, both inside
                    // field 1. A raw token at field 2 is what the spec sketched
                    // and it fails to decode.
                    p::message(&[p::bytes(
                        1,
                        &p::message(&[
                            p::uint(1, 0),
                            p::bytes(2, &p::bytes(1, b"mock-lan-token")),
                        ])?,
                    )])?
                }
                _ => {
                    // the first credential exchange asks the client to switch
                    // IDC, exactly like the real service did
                    let call = {
                        let mut state = mock.state.lock().unwrap();
                        state.auth_calls += 1;
                        state.auth_calls
                    };
                    match call {
                        1 => redirect_reply()?,
                        // The second call is a transient refusal carrying the
                        // service's own words - the shape a real refusal has, so
                        // the client's parser and its retry both get exercised.
                        2 => p::message(&[
                            p::bytes(
                                1,
                                &p::message(&[
                                    p::int32(1, -5),
                                    p::bytes(
                                        2,
                                        &p::message(&[p::bytes(
                                            1,
                                            b"<e>\n<ShowType>1</ShowType>\n<Content><![CDATA[mock refusal: retry]]></Content>\n<Action>2</Action>\n</e>",
                                        )])?,
                                    ),
                                ])?,
                            ),
                            p::uint(2, 0),
                        ])?,
                        _ => auth_reply(&plain, mock)?,
                    }
                }
            };
            build_prelogin_reply(cgi, &reply_plain, &ctx, &envelope.cookie, mock)
        }
        // authenticated, mode 5
        _ => {
            ensure!(
                path.starts_with("/cgi-bin/micromsg-bin/"),
                "unexpected path {path}"
            );
            // A restored session arrives before this mock process has seen a
            // login, so fall back to the session key it handed out earlier
            // instead of refusing: that is exactly the second-start case.
            let session = match mock.state.lock().unwrap().session_key.clone() {
                Some(key) => key,
                None => {
                    ensure!(
                        mock.state.lock().unwrap().renewed_ok,
                        "authenticated request before a login"
                    );
                    mock.state.lock().unwrap().renewed_key.clone()
                }
            };
            ensure!(envelope.encryption == 5, "expected mode 5");
            let decrypted = cbc_decrypt(&envelope.payload, &session)?;
            // the length is of the pre-compression body, so check before inflating
            ensure!(
                decrypted.len() == envelope.pre_encryption_length,
                "authenticated length mismatch"
            );
            let body = if envelope.compression == 1 {
                inflate(&decrypted)?
            } else {
                decrypted
            };
            let reply_plain = match cgi {
                138 => sync_reply(mock)?,
                // sendappmsg: the reply is an acceptance only with a non-zero id,
                // and it echoes the destination and the client id
                // sendfileuploadmsg: a v1_ token and a non-zero overwrite id
                6691 => {
                    let f = p::decode(&body)?;
                    let inner = p::decode(p::data(&f, 5)?)?;
                    let _name = String::from_utf8(p::data(&inner, 1)?.to_vec())?;
                    p::message(&[
                        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
                        p::bytes(2, b"v1_mock_token_AAAA"),
                        p::uint(3, 6_500_000),
                    ])?
                }
                222 => {
                    let f = p::decode(&body)?;
                    let client_id = p::scalar(&f, 10)?;
                    let app = p::decode(p::data(&f, 2)?)?;
                    let destination = String::from_utf8(p::data(&app, 4)?.to_vec())?;
                    p::message(&[
                        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
                        p::bytes(3, destination.as_bytes()),
                        p::uint(9, 6_600_000),
                        p::bytes(10, client_id.to_string().as_bytes()),
                    ])?
                }
                522 => send_reply(&body, mock)?,
                851 => init_contact_reply()?,
                182 => contact_reply(&body)?,
                8674 => contact_sync_reply()?,
                518 => {
                    mock.state.lock().unwrap().heartbeats += 1;
                    p::message(&[
                        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
                        p::uint(2, 240),
                        p::uint(3, 7),
                    ])?
                }
                15595 => p::message(&[
                    p::bytes(1, &p::message(&[p::uint(1, 0)])?),
                    p::bytes(2, &mod_contact("2222@chatroom", "一个群", "")?),
                    p::bytes(3, b"done"),
                    p::bytes(4, &p::message(&[p::uint(1, 0)])?),
                ])?,
                551 => room_reply(&body)?,
                379 => cdn_reply(mock)?,
                110 => {
                    mock.state.lock().unwrap().sent_images += 1;
                    media_ack(&body, 10)?
                }
                149 => {
                    mock.state.lock().unwrap().sent_videos += 1;
                    media_ack(&body, 6)?
                }
                127 => {
                    mock.state.lock().unwrap().sent_voices += 1;
                    voice_ack(&body)?
                }
                other => anyhow::bail!("the mock has no handler for cgi {other}"),
            };
            let encrypted = cbc_encrypt(&reply_plain, &session)?;
            reply_pack(
                0,
                cgi,
                reply_plain.len(),
                2,
                5,
                &envelope.cookie,
                &encrypted,
            )
        }
    }
}

/// A prelogin request, opened, plus what the reply needs from it.
struct PreloginCtx {
    client_point: Vec<u8>,
    enc_payload: Vec<u8>,
    plain: Vec<u8>,
    derived: Vec<u8>,
}

fn open_prelogin(request: &[u8], mock: &Arc<Mock>) -> Result<(Vec<u8>, PreloginCtx)> {
    let envelope = split(request)?;
    let f = p::decode(&envelope.payload)?;
    // the request is {1: version, 2: key, 3: enc_random, 4: auth_block, 5: enc_payload}
    ensure!(p::scalar(&f, 1)? == 1, "unexpected prelogin version");
    let key = p::decode(p::data(&f, 2)?)?;
    let client_point = p::data(&key, 2)?.to_vec();
    let enc_random = p::data(&f, 3)?.to_vec();
    let auth_block = p::data(&f, 4)?.to_vec();
    let enc_payload = p::data(&f, 5)?.to_vec();

    let shared = sha256(&p256_shared_x(&mock.longterm, &client_point)?);
    let prefix = [b"1415".as_slice(), &client_point].concat();
    let aad = sha256(&prefix);
    let random32 = envelope_open(&enc_random, &shared[..24], &aad)?;
    let derived = expand(&hmac(b"security hdkf expand", &random32)?, &aad, 56)?;
    let payload_aad = sha256(&[prefix, enc_random, auth_block].concat());
    let plain = envelope_open(&enc_payload, &derived[..24], &payload_aad)?;
    Ok((
        plain.clone(),
        PreloginCtx {
            client_point,
            enc_payload,
            plain,
            derived,
        },
    ))
}

/// The reply envelope. The server's reply point is the long-term key's, so the
/// client derives the very secret it used and the signature verifies against the
/// pin it holds.
fn build_prelogin_reply(
    cgi: u16,
    reply_plain: &[u8],
    ctx: &PreloginCtx,
    cookie: &[u8],
    mock: &Arc<Mock>,
) -> Result<Vec<u8>> {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let server_point = p256_public_point(&mock.longterm)?;
    let shared = sha256(&p256_shared_x(&mock.longterm, &ctx.client_point)?);
    let aad = sha256(
        &[
            &ctx.derived[24..],
            &ctx.plain,
            b"415",
            &server_point,
            b"1",
        ]
        .concat(),
    );
    let ciphertext = envelope_seal(reply_plain, &shared[..24], &aad, random::<12>()?)?;
    let signing = SigningKey::from(&mock.longterm);
    let signature: Signature = signing.sign(&sha256(
        &[ctx.enc_payload.as_slice(), &ciphertext].concat(),
    ));
    let message = p::message(&[
        p::bytes(
            1,
            &p::message(&[p::uint(1, 415), p::bytes(2, &server_point)])?,
        ),
        p::uint(2, 1),
        p::bytes(3, &ciphertext),
        p::bytes(4, signature.to_der().as_bytes()),
    ])?;
    reply_pack(0, cgi, reply_plain.len(), 2, 12, cookie, &message)
}

fn qr_reply(mock: &Arc<Mock>) -> Result<Vec<u8>> {
    use std::io::Cursor as IoCursor;
    let code = qrcode::QrCode::new(b"http://weixin.qq.com/x/mock")?;
    let image = code
        .render::<image::Luma<u8>>()
        .min_dimensions(200, 200)
        .build();
    let mut png = Vec::new();
    image::DynamicImage::ImageLuma8(image)
        .write_to(&mut IoCursor::new(&mut png), image::ImageFormat::Png)?;
    ensure!(png.len() > 33 && png[..8] == *b"\x89PNG\r\n\x1a\n", "bad png");
    let mut state = mock.state.lock().unwrap();
    if state.identifier.is_empty() {
        state.identifier = random::<16>()?.to_vec();
        state.notify_key = random::<16>()?.to_vec();
    }
    let identifier = state.identifier.clone();
    let notify_key = state.notify_key.clone();
    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::bytes(2, &p::buffer(&png)),
        p::bytes(3, &identifier),
        p::uint(4, 0),
        p::bytes(5, &p::buffer(&notify_key)),
    ])
}

fn poll_reply(mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let (status, notify_key, call, lan) = {
        let mut state = mock.state.lock().unwrap();
        state.poll_calls += 1;
        let call = state.poll_calls;
        // the first poll is a LAN risk challenge, the second stays pending, the
        // third is approved
        let (status, lan) = match call {
            1 => (0u64, true),
            2 => (0, false),
            _ => (2, false),
        };
        (status, state.notify_key.clone(), call, lan)
    };
    let mut notify = vec![p::uint(2, status)];
    if lan {
        // risk extension: {17: SKBuffer{1: {1: 11}}}
        notify.push(p::bytes(
            17,
            &p::buffer(&p::message(&[p::uint(1, 11)])?),
        ));
    }
    if status == 2 {
        notify.push(p::bytes(3, &[0xAAu8; 40]));
        notify.push(p::bytes(4, &[0xBBu8; 40]));
    }
    let sealed = cbc_encrypt(&p::message(&notify)?, &notify_key)?;
    let _ = call;
    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::bytes(
            3,
            &p::message(&[p::bytes(1, &p::buffer(&sealed)), p::uint(2, 0)])?,
        ),
    ])
}

fn auth_reply(manual_auth: &[u8], mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let f = p::decode(manual_auth)?;
    let rsa = p::decode(p::data(&f, 1)?)?;
    let ecdh = p::decode(p::data(&rsa, 2)?)?;
    ensure!(p::scalar(&ecdh, 1)? == 713, "expected P-224");
    let client_point = p::unbuffer(p::data(&ecdh, 2)?)?;

    let account = Ecdh::generate_for(Curve::P224)?;
    let secret = account.derive(&client_point)?;
    let session_key = random::<SESSION_KEY_LEN>()?.to_vec();
    let raw = cbc_encrypt(&session_key, &md5(&secret))?;

    let auth = p::message(&[
        p::uint(1, u64::from(UIN)),
        p::bytes(
            2,
            &p::message(&[p::int32(1, 713), p::bytes(2, &p::buffer(&account.public()?))])?,
        ),
        p::bytes(3, &p::buffer(&raw)),
        // field 4: the auto-auth token, and field 10 the installation identity -
        // a real login carries both, and they are what make a later start renew
        // or push instead of asking for another challenge.
        p::bytes(
            4,
            &p::buffer(
                &p::message(&[
                    p::bytes(1, &p::buffer(&[0x11u8; 32])),
                    p::bytes(2, &p::buffer(b"mock-device")),
                ])
                .unwrap(),
            ),
        ),
        p::bytes(10, &p::buffer(b"mock-key-info")),
        p::uint(19, 4), // bit 0x4: the session key is CBC-wrapped
    ])?;
    mock.state.lock().unwrap().session_key = Some(session_key);

    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::uint(2, 1), // key section present
        p::bytes(3, &auth),
        p::bytes(
            4,
            &p::message(&[p::bytes(1, OWN_USERNAME.as_bytes())])?,
        ),
    ])
}

/// `secautoauth`: unlike a manual auth the ECDH point sits at `f1.rsa.3.2`, and
/// the reply hands out a *new* session key (mask bit 1) so a caller whose saved key
/// is stale recovers instead of limping.
fn renew_reply(plain: &[u8], mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let f = p::decode(plain)?;
    let rsa = p::decode(p::data(&f, 1)?)?;
    let ecdh = p::decode(p::data(&rsa, 3)?)?;
    ensure!(p::scalar(&ecdh, 1)? == 713, "expected P-224");
    let client_point = p::unbuffer(p::data(&ecdh, 2)?)?;

    let account = Ecdh::generate_for(Curve::P224)?;
    let secret = account.derive(&client_point)?;
    let session_key = random::<SESSION_KEY_LEN>()?.to_vec();
    let raw = cbc_encrypt(&session_key, &md5(&secret))?;
    let auth = p::message(&[
        p::uint(1, u64::from(UIN)),
        p::bytes(
            2,
            &p::message(&[p::int32(1, 713), p::bytes(2, &p::buffer(&account.public()?))])?,
        ),
        p::bytes(3, &p::buffer(&raw)),
        p::bytes(4, &p::buffer(b"mock-auto-auth-token-32-bytes....")),
        p::bytes(10, &p::buffer(b"mock-key-info")),
        p::uint(19, 4),
    ])?;
    mock.state.lock().unwrap().session_key = Some(session_key);

    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::uint(2, 1), // key section present: adopt the fresh session key
        p::bytes(3, &auth),
        p::bytes(4, &p::message(&[p::bytes(1, b"wxid_mock_self")])?),
    ])
}

fn sync_reply(mock: &Arc<Mock>) -> Result<Vec<u8>> {
    // After a send, the next sync carries it back: that is what makes the sync
    // loop raise an event, which the rehearsal asserts.
    let (echo, serial) = {
        let guard = mock.state.lock().unwrap();
        match (guard.sent_text.last().cloned(), guard.echo_budget) {
            (Some(text), budget) if budget > 0 => (Some(text), 2 - budget),
            _ => (None, 0),
        }
    };
    if echo.is_some() {
        let mut guard = mock.state.lock().unwrap();
        guard.echo_budget -= 1;
    }
    let mut state = mock.state.lock().unwrap();
    state.sync_calls += 1;
    let first = state.sync_calls == 1;
    let command_id = if first || echo.is_some() { 5u64 } else { 51 };
    let message = if first {
        p::message(&[
            p::uint(4, 1), // text
            p::bytes(2, &p::bytes(1, PEER.as_bytes())),
            p::bytes(3, &p::bytes(1, OWN_USERNAME.as_bytes())),
            p::bytes(5, &p::bytes(1, b"hello from the mock")),
            p::bytes(8, &p::buffer(&[])),
            p::uint(9, 1_700_000_000),
            p::uint(12, 4242),
            p::uint(13, 7),
        ])?
    } else if let Some(text) = &echo {
        p::message(&[
            p::uint(4, 1), // text
            p::bytes(2, &p::bytes(1, PEER.as_bytes())),
            p::bytes(3, &p::bytes(1, OWN_USERNAME.as_bytes())),
            p::bytes(5, &p::bytes(1, text.as_bytes())),
            p::bytes(8, &p::buffer(&[])),
            p::uint(9, 1_700_000_100),
            p::uint(12, 5000 + u64::from(serial)),
            p::uint(13, 8),
        ])?
    } else {
        p::message(&[
            p::uint(4, 51),
            p::bytes(2, &p::bytes(1, OWN_USERNAME.as_bytes())),
            p::bytes(3, &p::bytes(1, PEER.as_bytes())),
            p::bytes(
                5,
                &p::bytes(
                    1,
                    br#"<msg><op id="5"><username>wxid_mock_peer</username><name>lastMessage</name><arg>{"messageSvrId":"4242","MsgCreateTime":"1700000000"}</arg></op></msg>"#,
                ),
            ),
            p::bytes(8, &p::buffer(&[])),
            p::uint(9, 1_700_000_100),
            p::uint(12, 4243),
        ])?
    };
    let cursor = p::message(&[
        p::uint(1, 1),
        p::bytes(2, &p::message(&[p::uint(1, 11), p::uint(2, 7)])?),
    ])?;
    p::message(&[
        p::uint(1, 0),
        p::bytes(
            2,
            &p::message(&[
                p::uint(1, 1),
                p::bytes(
                    2,
                    &p::message(&[p::uint(1, command_id), p::bytes(2, &p::buffer(&message))])?,
                ),
            ])?,
        ),
        p::uint(3, 0),
        p::bytes(4, &p::buffer(&cursor)),
    ])
}

fn send_reply(request: &[u8], mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let f = p::decode(request)?;
    let item = p::decode(p::data(&f, 2)?)?;
    let destination = p::decode(p::data(&item, 1)?)?;
    let destination = String::from_utf8(p::data(&destination, 1)?.to_vec())?;
    let content = String::from_utf8(p::data(&item, 2)?.to_vec())?;
    let client_id = p::scalar(&item, 5)?;
    mock.state.lock().unwrap().sent_text.push(content);

    let echoed = p::message(&[
        p::int32(1, 0),
        p::bytes(2, &p::bytes(1, destination.as_bytes())),
        p::uint(3, 1),
        p::uint(4, client_id),
        p::uint(5, 1),
        p::uint(6, 1),
        p::uint(7, 1),
        p::uint(8, 9_000_001),
    ])?;
    p::message(&[p::uint(1, 0), p::uint(2, 1), p::bytes(3, &echoed)])
}

/// The reply for `uploadmsgimg` / `uploadvideo`: echo the identity fields and
/// hand back a server message id at the documented slot.
fn media_ack(request: &[u8], id_field: u32) -> Result<Vec<u8>> {
    let f = p::decode(request)?;
    let mut fields = vec![p::bytes(1, &p::message(&[p::uint(1, 0)])?)];
    if id_field == 10 {
        // image: fields 3/4/5 echo client id, sender and destination, each as an
        // `SKString` ({1: bytes}), which is also how the client sends them.
        // the request carries client id, sender and destination at 2/3/4 while
        // the reply's fields are one further along: 3/4/5
        let client_id = p::decode(p::data(&f, 2)?)?;
        let sender = p::decode(p::data(&f, 3)?)?;
        let destination = p::decode(p::data(&f, 4)?)?;
        fields.push(p::bytes(3, &p::message(&[p::bytes(1, p::data(&client_id, 1)?)])?));
        fields.push(p::bytes(
            4,
            &p::message(&[p::bytes(1, p::data(&sender, 1)?)])?,
        ));
        fields.push(p::bytes(
            5,
            &p::message(&[p::bytes(1, p::data(&destination, 1)?)])?,
        ));
        fields.push(p::uint(10, 77_000_001));
    } else {
        // video: the same shift, and 6 is the message id
        for (reply_number, request_number) in [(3u32, 2u32), (4, 3), (5, 4)] {
            fields.push(p::bytes(reply_number, p::data(&f, request_number)?));
        }
        fields.push(p::uint(6, 77_000_002));
    }
    p::message(&fields)
}

/// The reply for one `uploadvoice` range. Its return code lives in field 10, and
/// the final range carries the message id in field 12.
/// A server message id the size of the real ones.
const VOICE_ID: u64 = 8_275_660_292_518_663_123;

fn voice_ack(request: &[u8]) -> Result<Vec<u8>> {
    let f = p::decode(request)?;
    let final_range = p::scalar(&f, 9)? != 0;
    let mut fields = vec![
        p::bytes(1, p::data(&f, 1)?),
        p::bytes(2, p::data(&f, 2)?),
        p::uint(3, p::scalar(&f, 3)?),
        p::uint(4, p::scalar(&f, 4)?),
        p::uint(5, 0),
        // Field 7 is the server message id on a non-final range; the final one
        // reports it at field 12 instead.
        // Real ids are u64 - a live text came back as 8275660292518663123 - and the
        // mock used a small number for a long time, which let a u32 narrowing bug
        // survive every rehearsal.
        p::uint(7, if final_range { 0 } else { VOICE_ID }),
        p::uint(8, 0),
        p::uint(9, u64::from(!final_range)),
        p::bytes(10, &p::message(&[p::uint(1, 0)])?),
    ];
    if final_range {
        fields.push(p::uint(12, VOICE_ID));
    }
    p::message(&fields)
}


/// The `-301` answer: field 5 carries the host-pair map to follow.
fn redirect_reply() -> Result<Vec<u8>> {
    let pair = |from: &str, to: &str| -> Result<Vec<u8>> {
        p::message(&[p::bytes(1, from.as_bytes()), p::bytes(2, to.as_bytes())])
    };
    let hosts = p::message(&[
        p::bytes(2, &pair("long.weixin.qq.com", "127.0.0.1")?),
        p::bytes(2, &pair("short.weixin.qq.com", "127.0.0.1")?),
    ])?;
    p::message(&[
        p::bytes(1, &p::message(&[p::int32(1, -301)])?),
        p::bytes(5, &p::message(&[p::bytes(1, &hosts)])?),
    ])
}

/// A `ModContact` blob: identity, nickname, remark, flags and type.
fn mod_contact(username: &str, nickname: &str, remark: &str) -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &p::bytes(1, username.as_bytes())),
        p::bytes(2, &p::bytes(1, nickname.as_bytes())),
        p::uint(8, 1),  // verify flag: a saved ordinary contact
        p::bytes(10, &p::bytes(1, remark.as_bytes())),
        p::uint(13, 3), // contact type
        p::bytes(30, b"mock-alias"),
        p::bytes(39, b"http://example.test/large.jpg"),
        p::bytes(40, b"http://example.test/small.jpg"),
    ])
}

/// `initcontact`: one identity, and the server says that is all.
fn init_contact_reply() -> Result<Vec<u8>> {
    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::uint(2, 7),
        p::uint(3, 0),
        p::uint(4, 0),
        p::bytes(5, FRIEND.as_bytes()),
    ])
}

/// `contactsync`: one page carrying one `ModContact`, then a zero continue flag.
fn contact_sync_reply() -> Result<Vec<u8>> {
    // field 3 is a SyncKeyBuffer: repeated {1: {1: key, 2: value}}, unlike the
    // message SyncKey which is {1: count, 2: entry}
    let cursor = p::message(&[p::bytes(
        1,
        &p::message(&[p::uint(1, 11), p::uint(2, 9)])?,
    )])?;
    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::uint(2, 0),
        p::bytes(3, &cursor),
        p::bytes(
            4,
            &p::message(&[
                p::int32(1, 2), // ModContact
                // The nickname matches the binary's default --contact, so the rehearsal exercises
        // the default path rather than overriding it.
        p::bytes(2, &mod_contact(FRIEND, "张三", "备注")?),
            ])?,
        ),
    ])
}

/// `getcontact`: the requested identities come back as `ModContact` slots.
fn contact_reply(request: &[u8]) -> Result<Vec<u8>> {
    let f = p::decode(request)?;
    let count = p::scalar(&f, 2)?;
    let mut fields = vec![
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::uint(2, count),
    ];
    for field in f.iter().filter(|f| f.number == 3) {
        let p::Value::Bytes(raw) = &field.value else {
            continue;
        };
        let requested = p::decode(raw)?;
        let username = String::from_utf8(p::data(&requested, 1)?.to_vec())?;
        let nickname = if username == FRIEND {
            "Mock Friend"
        } else {
            "Mock Other"
        };
        fields.push(p::bytes(3, &mod_contact(&username, nickname, "")?));
        fields.push(p::uint(4, 0));
    }
    p::message(&fields)
}

/// `getchatroommemberdetail`: one group with two members.
fn room_reply(request: &[u8]) -> Result<Vec<u8>> {
    let f = p::decode(request)?;
    let room = String::from_utf8(p::data(&f, 2)?.to_vec())?;
    let member = |name: &str, display: &str| -> Result<Vec<u8>> {
        p::message(&[
            p::bytes(1, name.as_bytes()),
            p::bytes(2, b"nick"),
            p::bytes(3, display.as_bytes()),
            p::uint(6, 1),
        ])
    };
    let members = p::message(&[
        p::uint(1, 2),
        p::bytes(2, &member(FRIEND, "群内显示名")?),
        p::bytes(2, &member(OWN_USERNAME, "自己")?),
    ])?;
    p::message(&[
        p::bytes(1, &p::message(&[p::uint(1, 0)])?),
        p::bytes(2, room.as_bytes()),
        p::uint(3, 5),
        p::bytes(4, &members),
    ])
}

/// `getcdndns`: one chat group whose only endpoint is this machine.
fn cdn_reply(mock: &Arc<Mock>) -> Result<Vec<u8>> {
    let auth_key = mock.state.lock().unwrap().cdn_auth_key.clone();
    let endpoint = p::message(&[p::bytes(1, b"127.0.0.1")])?;
    let group = p::message(&[
        p::uint(1, 1),
        p::uint(2, u64::from(UIN)),
        p::bytes(6, &endpoint),
        p::bytes(8, &p::buffer(&auth_key)),
    ])?;
    p::message(&[p::bytes(1, &p::message(&[p::uint(1, 0)])?), p::bytes(2, &group)])
}
