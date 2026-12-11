//! MMTLS: WeChat's TLS-shaped tunnel that carries every native request.
//!
//! It is *not* TLS. It is a bespoke record protocol with version `0xf104`:
//!
//! * record header `kind:u8 || version:u16be || length:u16be` for kinds
//!   `0x15` alert, `0x16` handshake, `0x17` application data, `0x19` early data;
//! * the handshake is ECDHE over P-256 with two offered client shares, the
//!   server picks one, and the transcript is bound together by HMAC "Finished"
//!   messages plus an ECDSA-SHA256 signature by a pinned server key;
//! * records are AES-GCM with a 12-byte nonce = `iv` with the big-endian record
//!   sequence XORed into bytes 4..12, and AAD = `sequence || record header`;
//! * the handshake also issues a *ticket* so later requests can skip it and send
//!   "early data" straight away.
//!
//! Two shapes are used on the wire:
//!
//! * **long link** — one persistent TCP connection to `long.weixin.qq.com:80`
//!   carrying `pack_longlink` frames (a 16-byte envelope with command + sequence);
//! * **short link** — a one-shot plaintext HTTP/1.1 `POST /mmtls/<random>` to
//!   `short.weixin.qq.com:80` whose body is a series of MMTLS records sealed
//!   with keys derived from the ticket's access PSK.

use crate::crypto::*;
use crate::MAX_MESSAGE_BYTES;
use anyhow::{ensure, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const VERSION: u16 = 0xf104;
pub const PORT: u16 = crate::NATIVE_PORT;
const MAX_RECORD_PLAINTEXT: usize = u16::MAX as usize - 16;
const RECEIVE_BUDGET: usize = 8 * 1024 * 1024;

/// Pinned server ECDSA P-256 public keys, one per MMTLS certificate version.
/// These are public data extracted from the native client's embedded config.
pub const PINNED_SERVER_KEYS: &[(u32, &str)] = &[
    (
        5,
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvDq9RQg9ho32ctJGZ1+KtEFksBSF\nEECOCnuhqRPPXQtmvUrUtVvfIdFommkrg/Iyd8vYMdDdtO8GkeoCkJ6FBA==\n-----END PUBLIC KEY-----\n",
    ),
    (
        1000,
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvNO5sjEzAoQpX1WVHmJEM7sNn4d5\nGRix7PLXtaU+wrQ5LgCEwxu6s7hcEUHMMTc9Tc2I+1cuJMaLgST3Q3yKXg==\n-----END PUBLIC KEY-----\n",
    ),
];

/// The server secret half of the handshake: `sha256` of the ECDH `x`.
pub fn derive_handshake_secret(shared_x: &[u8]) -> Result<Vec<u8>> {
    ensure!(shared_x.len() == 32, "invalid P-256 shared secret width");
    Ok(sha256(shared_x))
}

/// Environment override for the pinned secret, so an offline mock server can sign
/// with a key it actually owns: `WXPROTO_PIN_OVERRIDE_PEM`.
pub fn pinned_key_overridden(version: u32) -> Option<String> {
    let pem = std::env::var("WXPROTO_PIN_OVERRIDE_PEM").ok()?;
    let _ = version;
    (!pem.is_empty()).then_some(pem)
}

fn pinned_key(version: u32) -> Result<&'static str> {
    PINNED_SERVER_KEYS
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, pem)| *pem)
        .ok_or_else(|| anyhow::anyhow!("unsupported MMTLS certificate version {version}"))
}

// ---------------------------------------------------------------------------
// length-prefixed reader helpers
// ---------------------------------------------------------------------------

pub struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.bytes.len() - self.offset, "truncated structure");
        let b = &self.bytes[self.offset..self.offset + n];
        self.offset += n;
        Ok(b)
    }
    pub fn uint(&mut self, n: usize) -> Result<u64> {
        ensure!(n <= 8, "integer too wide");
        Ok(self.take(n)?.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)))
    }
    pub fn sized(&mut self, width: usize) -> Result<&'a [u8]> {
        let n = usize::try_from(self.uint(width)?)?;
        self.take(n)
    }
    pub fn end(&self) -> Result<()> {
        ensure!(self.offset == self.bytes.len(), "trailing structure bytes");
        Ok(())
    }
}

/// `u32be` length prefix.
pub fn section(b: &[u8]) -> Vec<u8> {
    [(b.len() as u32).to_be_bytes().as_slice(), b].concat()
}

/// `u16be` length prefix.
pub fn sized(b: &[u8]) -> Result<Vec<u8>> {
    ensure!(b.len() <= u16::MAX as usize, "section too large");
    Ok([(b.len() as u16).to_be_bytes().as_slice(), b].concat())
}

// ---------------------------------------------------------------------------
// records
// ---------------------------------------------------------------------------

pub struct Record {
    pub header: [u8; 5],
    pub body: Vec<u8>,
}

pub fn frame(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        (0x15..=0x19).contains(&kind) && body.len() <= u16::MAX as usize,
        "invalid MMTLS record"
    );
    Ok([
        vec![kind],
        VERSION.to_be_bytes().to_vec(),
        (body.len() as u16).to_be_bytes().to_vec(),
        body.to_vec(),
    ]
    .concat())
}

fn nonce(iv: &[u8], sequence: u64) -> Result<[u8; 12]> {
    ensure!(iv.len() == 12, "invalid MMTLS IV");
    let mut b: [u8; 12] = iv.try_into()?;
    for (i, v) in sequence.to_be_bytes().iter().enumerate() {
        b[i + 4] ^= *v;
    }
    Ok(b)
}

pub fn seal(kind: u8, plain: &[u8], key: &[u8], iv: &[u8], sequence: u64) -> Result<Vec<u8>> {
    ensure!(plain.len() <= MAX_RECORD_PLAINTEXT, "MMTLS plaintext too large");
    let header = frame(kind, &vec![0u8; plain.len() + 16])?[..5].to_vec();
    let aad = [sequence.to_be_bytes().as_slice(), &header].concat();
    let (cipher, tag) = gcm_seal(key, &nonce(iv, sequence)?, &aad, plain)?;
    Ok([header, cipher, tag.to_vec()].concat())
}

pub fn open_record(record: &Record, key: &[u8], iv: &[u8], sequence: u64) -> Result<Vec<u8>> {
    ensure!(record.body.len() >= 16, "missing authentication tag");
    let n = record.body.len() - 16;
    gcm_open(
        key,
        &nonce(iv, sequence)?,
        &[sequence.to_be_bytes().as_slice(), &record.header].concat(),
        &record.body[..n],
        &record.body[n..],
    )
}

pub struct Traffic {
    pub client_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub client_iv: Vec<u8>,
    pub server_iv: Vec<u8>,
}

pub fn traffic(secret: &[u8], label: &str, transcript: &[u8]) -> Result<Traffic> {
    let b = expand(
        secret,
        &[label.as_bytes(), &sha256(transcript)].concat(),
        56,
    )?;
    Ok(Traffic {
        client_key: b[..16].to_vec(),
        server_key: b[16..32].to_vec(),
        client_iv: b[32..44].to_vec(),
        server_iv: b[44..56].to_vec(),
    })
}

/// Unwrap `section(section(kind || sized(value)))`.
fn signed_payload(bytes: &[u8], kind: u8) -> Result<Vec<u8>> {
    let mut top = Cursor::new(bytes);
    let mut body = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(body.uint(1)? == u64::from(kind), "unexpected handshake message");
    let value = body.sized(2)?.to_vec();
    body.end()?;
    Ok(value)
}

#[derive(Clone)]
pub struct Ticket {
    pub kind: u8,
    pub lifetime: u32,
    pub reserved: u32,
    pub nonce: Vec<u8>,
    pub opaque: Vec<u8>,
}

#[derive(Clone)]
pub struct ShortSession {
    pub access_psk: Vec<u8>,
    pub ticket: Ticket,
}

struct ServerHello {
    key_id: u32,
    point: Vec<u8>,
    region: u32,
    version: u32,
}

fn parse_server_hello(bytes: &[u8]) -> Result<ServerHello> {
    let mut top = Cursor::new(bytes);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(
        b.uint(1)? == 2 && b.take(2)? == VERSION.to_le_bytes() && b.uint(2)? == 0xc02b,
        "unsupported ServerHello"
    );
    b.take(32)?;
    let mut e = Cursor::new(b.sized(4)?);
    b.end()?;
    let count = e.uint(1)?;
    let (mut share, mut cert) = (None, None);
    for _ in 0..count {
        let mut x = Cursor::new(e.sized(4)?);
        let kind = x.uint(2)?;
        match kind {
            0x11 => {
                let id = x.uint(4)? as u32;
                let point = x.sized(2)?.to_vec();
                ensure!(point.len() == 65 && point[0] == 4, "invalid ECDH point");
                x.end()?;
                share = Some((id, point));
            }
            0x13 => {
                let region = x.uint(4)? as u32;
                let version = x.uint(4)? as u32;
                x.end()?;
                cert = Some((region, version));
            }
            _ => {}
        }
    }
    e.end()?;
    let (key_id, point) = share.ok_or_else(|| anyhow::anyhow!("missing ECDH selection"))?;
    let (region, version) = cert.ok_or_else(|| anyhow::anyhow!("missing certificate selection"))?;
    Ok(ServerHello {
        key_id,
        point,
        region,
        version,
    })
}

fn parse_tickets(input: &[u8]) -> Result<Vec<Ticket>> {
    let mut top = Cursor::new(input);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(b.uint(1)? == 4, "expected tickets");
    let count = b.uint(1)?;
    ensure!((1..=4).contains(&count), "invalid ticket count");
    let mut out = Vec::new();
    for _ in 0..count {
        let mut t = Cursor::new(b.sized(4)?);
        let kind = t.uint(1)? as u8;
        let lifetime = t.uint(4)? as u32;
        t.sized(2)?;
        let reserved = t.uint(4)? as u32;
        let nonce = t.sized(2)?.to_vec();
        let opaque = t.sized(2)?.to_vec();
        t.end()?;
        ensure!(nonce.len() == 12 && !opaque.is_empty(), "invalid ticket");
        out.push(Ticket {
            kind,
            lifetime,
            reserved,
            nonce,
            opaque,
        });
    }
    b.end()?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// long link
// ---------------------------------------------------------------------------

pub struct Longlink {
    pub command: u32,
    pub sequence: u32,
    pub payload: Vec<u8>,
}

pub fn pack_longlink(command: u32, sequence: u32, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= 65503, "longlink body too large");
    Ok([
        ((16 + payload.len()) as u32).to_be_bytes().to_vec(),
        0x10u16.to_be_bytes().to_vec(),
        1u16.to_be_bytes().to_vec(),
        command.to_be_bytes().to_vec(),
        sequence.to_be_bytes().to_vec(),
        payload.to_vec(),
    ]
    .concat())
}

pub fn unpack_longlink(input: &[u8]) -> Result<Longlink> {
    let mut c = Cursor::new(input);
    ensure!(
        c.uint(4)? == input.len() as u64 && c.uint(2)? == 0x10 && c.uint(2)? == 1,
        "invalid longlink envelope"
    );
    let command = c.uint(4)? as u32;
    let sequence = c.uint(4)? as u32;
    let payload = c.take(input.len() - 16)?.to_vec();
    Ok(Longlink {
        command,
        sequence,
        payload,
    })
}

/// An authenticated MMTLS long link. Dropping it closes the TCP connection.
pub struct LongLink {
    stream: TcpStream,
    traffic: Traffic,
    outgoing: u64,
    incoming: u64,
    pending_records: Vec<u8>,
    pending_packets: Vec<u8>,
    /// Resumption ticket issued by this handshake, for [`short_exchange`].
    pub short: ShortSession,
    pub certificate_region: u32,
    pub certificate_version: u32,
}

/// The ClientHello **body** (no record header): the handshake transcript is
/// built from bodies, not from framed records.
fn handshake_hello(now_secs: u32, keys: &[Ecdh; 2]) -> Result<Vec<u8>> {
    let mut shares = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        shares.extend(section(
            &[
                ((i as u32) + 5).to_be_bytes().to_vec(),
                sized(&k.public()?)?,
            ]
            .concat(),
        ));
    }
    let mut extra = vec![0u8; 4];
    extra.push(2);
    extra.extend(5u32.to_be_bytes());
    extra.extend(1000u32.to_be_bytes());
    let extension = section(&[0x10u16.to_be_bytes().to_vec(), vec![2], shares, extra].concat());
    let hello = section(
        &[
            vec![1],
            VERSION.to_le_bytes().to_vec(),
            vec![1],
            0xc02bu16.to_be_bytes().to_vec(),
            random::<32>()?.to_vec(),
            now_secs.to_be_bytes().to_vec(),
            section(&[vec![1], extension].concat()),
        ]
        .concat(),
    );
    Ok(hello)
}

async fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: tokio::time::Instant) -> Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(!left.is_zero(), "MMTLS deadline exceeded");
        let n = tokio::time::timeout(left, stream.read(&mut buf[filled..]))
            .await
            .map_err(|_| anyhow::anyhow!("MMTLS read timeout"))??;
        ensure!(n > 0, "MMTLS connection closed");
        filled += n;
    }
    Ok(())
}

async fn read_record(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
    received: &mut usize,
) -> Result<Record> {
    let mut h = [0u8; 5];
    read_exact_deadline(stream, &mut h, deadline).await?;
    ensure!(
        (0x15..=0x19).contains(&h[0]) && u16::from_be_bytes([h[1], h[2]]) == VERSION,
        "unexpected MMTLS header"
    );
    let n = u16::from_be_bytes([h[3], h[4]]) as usize;
    *received += n + 5;
    ensure!(*received <= RECEIVE_BUDGET, "MMTLS receive budget exceeded");
    let mut body = vec![0u8; n];
    read_exact_deadline(stream, &mut body, deadline).await?;
    ensure!(h[0] != 0x15, "server sent an MMTLS alert");
    Ok(Record { header: h, body })
}


/// Connect to `host:port`, trying every resolved address.
///
/// The native hosts resolve to six addresses that are not equally reachable
/// from every network, and `TcpStream::connect` gives up on the first failure,
/// so walk them with a slice of the total timeout each.
async fn connect_host(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = None;
    let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| anyhow::anyhow!("resolve {host}: {e}"))?
        .collect();
    addrs.sort_by_key(|a| (a.is_ipv6(), a.to_string()));
    addrs.dedup();
    for addr in addrs {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let slice = (left / 2).max(Duration::from_millis(3000)).min(left);
        match tokio::time::timeout(slice, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = Some(anyhow::Error::from(e)),
            Err(_) => last = Some(anyhow::anyhow!("connect to {addr} timed out")),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no address for {host}:{port}")))
}

impl LongLink {
    /// Perform the handshake and prove the session with the mandatory NOOP
    /// exchange. Network I/O only; no business payload is inside.
    pub async fn connect(host: &str, timeout: Duration) -> Result<Self> {
        ensure!(validate_host(host), "unsupported native host {host}");
        let deadline = tokio::time::Instant::now() + timeout;
        let mut stream = connect_host(host, PORT, timeout).await?;
        stream.set_nodelay(true).ok();

        let keys = [
            Ecdh::generate_for(Curve::P256)?,
            Ecdh::generate_for(Curve::P256)?,
        ];
        let now_secs = unix_time()?;
        let hello = handshake_hello(now_secs, &keys)?;
        let hello_wire = frame(0x16, &hello)?;
        stream.write_all(&hello_wire).await?;
        eprintln!("[mmtls] ClientHello sent ({} bytes)", hello_wire.len());

        let mut received = 0usize;
        let server_record = read_record(&mut stream, deadline, &mut received).await?;
        ensure!(server_record.header[0] == 0x16, "expected ServerHello");
        let server = parse_server_hello(&server_record.body)?;
        eprintln!("[mmtls] ServerHello: key_id={} region={} version={} point_len={}",
            server.key_id, server.region, server.version, server.point.len());
        let index = server
            .key_id
            .checked_sub(5)
            .ok_or_else(|| anyhow::anyhow!("server selected an unoffered key"))? as usize;
        ensure!(index < 2, "server selected an unoffered key");

        let mut shared_x = keys[index].derive(&server.point)?;
        ensure!(shared_x.len() == 32, "unexpected P-256 secret width");
        let secret = sha256(&shared_x);
        shared_x.zeroize_fill();

        let mut transcript = [hello, server_record.body].concat();
        let handshake = traffic(&secret, "handshake key expansion", &transcript)?;
        eprintln!("[mmtls] handshake keys derived");

        // 1) server signature over sha256(transcript), verified against a pin
        let signature_body = open_record(
            &read_record(&mut stream, deadline, &mut received).await?,
            &handshake.server_key,
            &handshake.server_iv,
            1,
        )?;
        let signature = signed_payload(&signature_body, 0x0f)?;
        eprintln!("[mmtls] signature record opened, sig={} bytes", signature.len());
        // An offline mock server signs with a key it owns; otherwise the pin.
        let pem = match pinned_key_overridden(server.version) {
            Some(pem) => pem,
            None => pinned_key(server.version)?.to_string(),
        };
        verify_ecdsa_p256_pem(&pem, &sha256(&transcript), &signature)
            .context("MMTLS server signature verification")?;
        eprintln!("[mmtls] server signature verified");
        transcript.extend_from_slice(&signature_body);

        // 2) server tickets -> access PSK for future short links
        let ticket_body = open_record(
            &read_record(&mut stream, deadline, &mut received).await?,
            &handshake.server_key,
            &handshake.server_iv,
            2,
        )?;
        let tickets = parse_tickets(&ticket_body)?;
        eprintln!("[mmtls] {} ticket(s)", tickets.len());
        let access_psk = expand(
            &secret,
            &[b"PSK_ACCESS".as_slice(), &sha256(&transcript)].concat(),
            32,
        )?;
        transcript.extend_from_slice(&ticket_body);

        // 3) server Finished must match, then we answer with our own
        let finish = signed_payload(
            &open_record(
                &read_record(&mut stream, deadline, &mut received).await?,
                &handshake.server_key,
                &handshake.server_iv,
                3,
            )?,
            0x14,
        )?;
        eprintln!("[mmtls] finished record opened");
        let expected = hmac(&expand(&secret, b"server finished", 32)?, &sha256(&transcript))?;
        ensure!(
            constant_time_eq(&finish, &expected),
            "MMTLS server Finished mismatch"
        );
        let client_finish = hmac(&expand(&secret, b"client finished", 32)?, &sha256(&transcript))?;
        stream
            .write_all(&seal(
                0x16,
                &section(&[vec![0x14], sized(&client_finish)?].concat()),
                &handshake.client_key,
                &handshake.client_iv,
                1,
            )?)
            .await?;

        // 4) application keys, then the NOOP proof
        let expanded = expand(
            &secret,
            &[b"expanded secret".as_slice(), &sha256(&transcript)].concat(),
            32,
        )?;
        let application = traffic(&expanded, "application data key expansion", &transcript)?;
        stream
            .write_all(&seal(
                0x17,
                &pack_longlink(6, u32::MAX, &[])?,
                &application.client_key,
                &application.client_iv,
                2,
            )?)
            .await?;
        let noop_reply = open_record(
            &read_record(&mut stream, deadline, &mut received).await?,
            &application.server_key,
            &application.server_iv,
            4,
        )?;
        eprintln!("[mmtls] application NOOP opened");
        let noop = unpack_longlink(&noop_reply)?;
        ensure!(
            noop.command == 0x3b9a_ca06 && noop.sequence == u32::MAX && noop.payload.is_empty(),
            "unexpected NOOP reply"
        );

        Ok(Self {
            stream,
            traffic: application,
            outgoing: 3,
            incoming: 5,
            pending_records: Vec::new(),
            pending_packets: Vec::new(),
            short: ShortSession {
                access_psk,
                ticket: tickets[0].clone(),
            },
            certificate_region: server.region,
            certificate_version: server.version,
        })
    }

    /// Seal and write one long-link frame.
    pub async fn send_application(
        &mut self,
        command: u32,
        sequence: u32,
        payload: &[u8],
    ) -> Result<()> {
        let bytes = seal(
            0x17,
            &pack_longlink(command, sequence, payload)?,
            &self.traffic.client_key,
            &self.traffic.client_iv,
            self.outgoing,
        )?;
        self.outgoing += 1;
        self.stream.write_all(&bytes).await?;
        Ok(())
    }

    /// Wait up to `timeout` for the next decrypted long-link frame.
    pub async fn poll_application(&mut self, timeout: Duration) -> Result<Option<Longlink>> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = vec![0u8; 65540];
        loop {
            if let Some(packet) = self.next_packet()? {
                return Ok(Some(packet));
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let n = match tokio::time::timeout(left, self.stream.read(&mut buf)).await {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => anyhow::bail!("MMTLS connection closed"),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
            };
            self.pending_records.extend_from_slice(&buf[..n]);
        }
    }

    fn next_packet(&mut self) -> Result<Option<Longlink>> {
        loop {
            if self.pending_packets.len() >= 4 {
                let n = u32::from_be_bytes(self.pending_packets[..4].try_into()?) as usize;
                ensure!((16..=MAX_MESSAGE_BYTES + 16).contains(&n), "bad longlink length");
                ensure!(
                    self.pending_packets.len() < 8 || self.pending_packets[4..8] == [0, 16, 0, 1],
                    "bad longlink envelope"
                );
                if self.pending_packets.len() >= n {
                    let packet = unpack_longlink(&self.pending_packets[..n])?;
                    self.pending_packets.drain(..n);
                    return Ok(Some(packet));
                }
            }
            if self.pending_records.len() < 5 {
                return Ok(None);
            }
            let h: [u8; 5] = self.pending_records[..5].try_into()?;
            ensure!(
                h[0] == 0x17 && u16::from_be_bytes([h[1], h[2]]) == VERSION,
                "unexpected persistent MMTLS record"
            );
            let n = u16::from_be_bytes([h[3], h[4]]) as usize;
            if self.pending_records.len() < n + 5 {
                return Ok(None);
            }
            let record = Record {
                header: h,
                body: self.pending_records[5..n + 5].to_vec(),
            };
            let plain = open_record(
                &record,
                &self.traffic.server_key,
                &self.traffic.server_iv,
                self.incoming,
            )?;
            self.incoming += 1;
            self.pending_records.drain(..n + 5);
            self.pending_packets.extend_from_slice(&plain);
        }
    }
}

// ---------------------------------------------------------------------------
// short link
// ---------------------------------------------------------------------------

/// One plaintext HTTP/1.1 request whose body is the MMTLS record stream.
pub async fn short_exchange(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    ensure!(validate_host(host), "unsupported native host {host}");
    ensure!(valid_short_route(path), "unsupported native route {path}");
    ensure!(payload.len() <= MAX_MESSAGE_BYTES, "payload too large");

    let (hello, extensions) = early_hello(&session.ticket, unix_time()?)?;
    let keys = expand(
        &session.access_psk,
        &[b"early data key expansion".as_slice(), &sha256(&hello)].concat(),
        28,
    )?;
    let route = section(
        &[
            sized(path.as_bytes())?,
            sized(host.as_bytes())?,
            section(payload),
        ]
        .concat(),
    );
    let mut wire = [
        frame(0x19, &hello)?,
        seal(0x19, &extensions, &keys[..16], &keys[16..], 1)?,
    ]
    .concat();
    let mut sequence = 2u64;
    for chunk in route.chunks(MAX_RECORD_PLAINTEXT) {
        wire.extend(seal(0x17, chunk, &keys[..16], &keys[16..], sequence)?);
        sequence += 1;
    }
    wire.extend(seal(
        0x15,
        &section(&[0, 1, 1]),
        &keys[..16],
        &keys[16..],
        sequence,
    )?);

    let url_path = format!("/mmtls/{}", hex::encode(random::<4>()?));
    let body = http_post(host, PORT, &url_path, &wire, timeout).await?;
    decode_short_reply(&body, session, &hello, &extensions)
}

fn early_hello(ticket: &Ticket, now: u32) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(
        ticket.nonce.len() == 12 && !ticket.opaque.is_empty(),
        "invalid short ticket"
    );
    let encoded = [
        vec![ticket.kind],
        ticket.lifetime.to_be_bytes().to_vec(),
        sized(&[])?,
        ticket.reserved.to_be_bytes().to_vec(),
        sized(&ticket.nonce)?,
        sized(&ticket.opaque)?,
    ]
    .concat();
    let ext = section(&[0x0fu16.to_be_bytes().to_vec(), vec![1], section(&encoded)].concat());
    let hello = section(
        &[
            vec![1],
            VERSION.to_le_bytes().to_vec(),
            vec![1],
            0xa8u16.to_be_bytes().to_vec(),
            random::<32>()?.to_vec(),
            now.to_be_bytes().to_vec(),
            section(&[vec![1], ext].concat()),
        ]
        .concat(),
    );
    let extensions = section(
        &[
            vec![8],
            section(
                &[
                    vec![1],
                    section(&[0x12u16.to_be_bytes().to_vec(), now.to_be_bytes().to_vec()].concat()),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    Ok((hello, extensions))
}

fn decode_short_reply(
    input: &[u8],
    session: &ShortSession,
    hello: &[u8],
    extensions: &[u8],
) -> Result<Vec<u8>> {
    let mut c = Cursor::new(input);
    let mut records = Vec::new();
    while c.offset < input.len() {
        let h: [u8; 5] = c.take(5)?.try_into()?;
        ensure!(
            (0x15..=0x19).contains(&h[0]) && u16::from_be_bytes([h[1], h[2]]) == VERSION,
            "invalid shortlink header"
        );
        records.push(Record {
            header: h,
            body: c.take(u16::from_be_bytes([h[3], h[4]]) as usize)?.to_vec(),
        });
    }
    ensure!(
        records.len() >= 4
            && records[0].header[0] == 0x16
            && records[1].header[0] == 0x16
            && records.last().unwrap().header[0] == 0x15
            && records[2..records.len() - 1]
                .iter()
                .all(|r| r.header[0] == 0x17),
        "invalid shortlink sequence"
    );
    let server = &records[0];
    let mut top = Cursor::new(&server.body);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(
        b.uint(1)? == 2 && b.take(2)? == VERSION.to_le_bytes() && b.uint(2)? == 0xa8,
        "unsupported shortlink selection"
    );
    b.take(32)?;
    let mut e = Cursor::new(b.sized(4)?);
    b.end()?;
    ensure!(e.uint(1)? == 0, "unsupported shortlink extensions");
    e.end()?;

    let transcript = [hello, extensions, &server.body].concat();
    let keys = expand(
        &session.access_psk,
        &[b"handshake key expansion".as_slice(), &sha256(&transcript)].concat(),
        28,
    )?;
    let finish = signed_payload(&open_record(&records[1], &keys[..16], &keys[16..], 1)?, 0x14)?;
    let expected = hmac(
        &expand(&session.access_psk, b"server finished", 32)?,
        &sha256(&transcript),
    )?;
    ensure!(
        constant_time_eq(&finish, &expected),
        "shortlink Finished mismatch"
    );
    let mut plain = Vec::new();
    for (i, r) in records[2..records.len() - 1].iter().enumerate() {
        plain.extend(open_record(r, &keys[..16], &keys[16..], i as u64 + 2)?);
        ensure!(plain.len() <= MAX_MESSAGE_BYTES, "shortlink plaintext too large");
    }
    ensure!(
        open_record(
            records.last().unwrap(),
            &keys[..16],
            &keys[16..],
            records.len() as u64 - 1
        )? == section(&[0, 1, 1]),
        "unexpected shortlink close"
    );
    Ok(plain)
}

/// Routes the native client is willing to name.
fn valid_short_route(path: &str) -> bool {
    const EXACT: &[&str] = &[
        "/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth",
        "/cgi-bin/mmpay-bin/receivewxhb",
        "/cgi-bin/mmpay-bin/openwxhb",
        "/cgi-bin/mmpay-bin/qrydetailwxhb",
    ];
    let ordinary = path.starts_with("/cgi-bin/micromsg-bin/")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'-');
    ordinary || EXACT.contains(&path)
}

pub fn validate_host(name: &str) -> bool {
    // An IPv4 literal is accepted too, so a test can aim the client at a mock
    // server on localhost without touching DNS.
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    !name.is_empty()
        && name.len() <= 253
        && name.is_ascii()
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !s.starts_with('-')
                && !s.ends_with('-')
        })
        && (name.ends_with(".wechat.com") || name.ends_with(".weixin.qq.com"))
}

// ---------------------------------------------------------------------------
// tiny HTTP/1.1 client (plaintext, `Connection: close`)
// ---------------------------------------------------------------------------

/// POST, retrying **once** when the server closes without answering.
///
/// The real carrier does that occasionally (`sgshort.wechat.com` did it during a live
/// verification, which cost the video and the voice send). An empty reply cannot have
/// submitted anything, so a retry on a fresh connection is safe - unlike a retry after
/// a partial answer, which is why only the empty case is retried.
async fn http_post(
    host: &str,
    port: u16,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match http_post_once(host, port, path, body, timeout).await? {
        Some(raw) => Ok(raw),
        None => {
            eprintln!("{host}{path}: empty reply, retrying once");
            tokio::time::sleep(Duration::from_millis(300)).await;
            match http_post_once(host, port, path, body, timeout).await? {
                Some(raw) => Ok(raw),
                None => anyhow::bail!("shortlink response was empty twice from {host}"),
            }
        }
    }
}

/// One attempt. `Ok(None)` means the connection was accepted and closed with no bytes.
async fn http_post_once(
    host: &str,
    port: u16,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = connect_host(host, port, timeout).await?;
    stream.set_nodelay(true).ok();

    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: MicroMessenger Client\r\n\
         Content-Type: application/octet-stream\r\n\
         Upgrade: mmtls\r\n\
         Accept: */*\r\n\
         Cache-Control: no-cache\r\n\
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
        ensure!(!left.is_zero(), "shortlink read timeout");
        let n = match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Err(_) => break,
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
        };
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_MESSAGE_BYTES + 65536 {
            anyhow::bail!("shortlink response too large");
        }
    }

    if raw.is_empty() {
        eprintln!(
            "shortlink {path}: empty reply ({} bytes sent, host {host})",
            request.len()
        );
        return Ok(None);
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("shortlink response has no header terminator"))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("shortlink response has no status"))?;
    let headers = head.to_ascii_lowercase();
    let mut body = raw[split + 4..].to_vec();
    if let Some(len) = header_value(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
    {
        ensure!(body.len() >= len, "shortlink body truncated");
        body.truncate(len);
    }
    ensure!(status == 200, "shortlink HTTP status {status}");
    Ok(Some(body))
}

fn header_value<'a>(headers_lowercase: &'a str, name: &str) -> Option<&'a str> {
    headers_lowercase
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map(str::trim)
}

fn unix_time() -> Result<u32> {
    Ok(u32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?)
}

trait ZeroizeFill {
    fn zeroize_fill(&mut self);
}
impl ZeroizeFill for Vec<u8> {
    fn zeroize_fill(&mut self) {
        self.iter_mut().for_each(|b| *b = 0);
    }
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn an_empty_reply_is_retried_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // first connection: read the request, close without a single byte back
            let (mut first, _) = listener.accept().await.unwrap();
            let _ = first.read(&mut buf).await;
            drop(first);
            // second: answer properly
            let (mut second, _) = listener.accept().await.unwrap();
            let _ = second.read(&mut buf).await;
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await
                .unwrap();
            second.flush().await.unwrap();
        });
        let raw = http_post(
            "127.0.0.1",
            port,
            "/x",
            b"ping",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(raw, b"hi", "the retry used the second connection");
        server.await.unwrap();
    }
    use super::*;

    #[test]
    fn longlink_frame_round_trip() {
        let wire = pack_longlink(121, 7, b"payload").unwrap();
        assert_eq!(wire.len(), 16 + 7);
        let p = unpack_longlink(&wire).unwrap();
        assert_eq!((p.command, p.sequence), (121, 7));
        assert_eq!(p.payload, b"payload");
        assert!(unpack_longlink(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn record_seal_open_round_trip() {
        let key = vec![9u8; 16];
        let iv = vec![1u8; 12];
        let wire = seal(0x17, b"hello", &key, &iv, 42).unwrap();
        let h: [u8; 5] = wire[..5].try_into().unwrap();
        assert_eq!(h[0], 0x17);
        assert_eq!(u16::from_be_bytes([h[1], h[2]]), VERSION);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, 5 + 16);
        let rec = Record {
            header: h,
            body: wire[5..].to_vec(),
        };
        assert_eq!(open_record(&rec, &key, &iv, 42).unwrap(), b"hello");
        assert!(open_record(&rec, &key, &iv, 41).is_err());
    }

    #[test]
    fn nonce_mixes_sequence_into_the_iv() {
        let iv = [0u8; 12];
        let n = nonce(&iv, 0x0102030405060708).unwrap();
        assert_eq!(n[..4], [0, 0, 0, 0]);
        assert_eq!(n[4..], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn route_and_validate_hostation() {
        assert!(valid_short_route("/cgi-bin/micromsg-bin/newsync"));
        assert!(valid_short_route("/cgi-bin/micromsg-bin/uploadmsgimg"));
        assert!(!valid_short_route("/cgi-bin/micromsg-bin/a?x=1"));
        assert!(validate_host("long.weixin.qq.com"));
        assert!(validate_host("sgshort.wechat.com"));
        assert!(!validate_host("example.com"));
    }

    #[test]
    fn pinned_keys_parse() {
        use p256::pkcs8::DecodePublicKey;
        for (v, pem) in PINNED_SERVER_KEYS {
            p256::ecdsa::VerifyingKey::from_public_key_pem(pem)
                .unwrap_or_else(|e| panic!("pin {v} does not parse: {e}"));
        }
        assert!(pinned_key(5).is_ok());
        assert!(pinned_key(1000).is_ok());
        assert!(pinned_key(1).is_err());
    }

    #[test]
    fn hello_shape_matches_the_documented_client_hello() {
        let keys = [
            Ecdh::generate_for(Curve::P256).unwrap(),
            Ecdh::generate_for(Curve::P256).unwrap(),
        ];
        let body = handshake_hello(1_700_000_000, &keys).unwrap();
        let wire = frame(0x16, &body).unwrap();
        assert_eq!(wire[0], 0x16);
        assert_eq!(u16::from_be_bytes([wire[1], wire[2]]), VERSION);
        let body_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert_eq!(body_len, wire.len() - 5);
    }
}
