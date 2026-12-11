# Protocol reference

What `wxproto` implements, byte by byte. Written from the wire up, so it can be
reproduced from this file alone; every number here is the one in the code.
See [`ANALYSIS.md`](ANALYSIS.md) for how each of them was obtained and
[`spec/`](spec/) for the raw notes.

Everything is little-endian unless marked **BE**.

## A note on the numbers

The header's cgi number is advisory: the service routes on the URL path. An
installed client even ships its own name -> number table, which disagrees with the
numbers here for every call it lists - see [CGI-NUMBERS.md](CGI-NUMBERS.md), and
`scripts\cgi-table.ps1` to print that table and the comparison.

## 0. Shape of a call

```text
TCP :80 long.weixin.qq.com      MMTLS handshake, then the session is closed again
  -> resumption ticket + access PSK              (cached ~50 min)
TCP :80 short.weixin.qq.com
  POST /mmtls/<4 random bytes>
    body: MMTLS early-data records under the ticket PSK
      -> business envelope  (AES-192-GCM over an ECDH secret, zlib)
         -> mm header + CGI payload  (AES-128-CBC or AES-192-GCM)
```

The login flow is the only one on the *prelogin* envelope (mode 12): it carries
its own ECDH exchange and needs no session keys, which is why a QR can be
requested before the account exists.

## 1. MMTLS

A bespoke record protocol at version `0xf104`. It is not TLS.

### 1.1 Records

```text
kind : u8       0x15 alert, 0x16 handshake, 0x17 application, 0x19 early data
version : u16 BE   always 0xf104
length : u16 BE    body length
body : ciphertext || tag(16)
```

* nonce (12 B) = IV with `sequence` (u64 BE) XORed into bytes 4..12
* AAD = `sequence` (u64 BE) || the 5 record header bytes
* AES-128-GCM; max plaintext per record 65 519
* the *sequence counter is shared by handshake and application records for a
  direction*: the server's first handshake record is sequence 1, its first
  application record is 4. The client therefore starts `outgoing = 3`,
  `incoming = 5`.

### 1.2 Handshake

ClientHello body (no frame; the transcript uses bodies, not framed records):

```text
section( 01 | f1 04 | 01 | c0 2b | random(32) | now BE(4) | section(01 | ext) )
ext = section( 00 10 | 02 | shares | extra )
shares = 2 x section( key_id BE(4)=5,6 | sized(sec1_point) )
extra  = 00 00 00 00 | 02 | 00000005 | 000003e8
```

ServerHello is parsed as: `01 == 2`, `take(2) == f1 04 LE`, `02 == 0xc02b`,
`take(32)`, then extensions: `0x11` = `{4: key_id, 2: sized(point)}` (the chosen
share – must be one we offered) and `0x13` = `{4: region BE, 4: cert_version BE}`.

```text
secret    = sha256(P-256 ECDH x of the chosen key against the server point)
transcript= client_hello_body || server_hello_body
traffic(label) = HKDF-Expand(secret, label || sha256(transcript), 56)
                 -> client_key[0..16], server_key[16..32], client_iv[32..44],
                    server_iv[44..56]
```

Then, in order, all opened with the *handshake* server keys:

1. sequence 1, handshake message `0x0f`: an ECDSA-SHA256 signature over
   `sha256(transcript)`, verified against the pin for `cert_version`
   (5 or 1000). The signature record body is appended to the transcript.
2. sequence 2, handshake message `04`: `count` in `1..=4` tickets, each
   `{kind u8, lifetime BE(4), sized(2), reserved BE(4), sized(12), sized(opaque)}`.
   `access_psk = HKDF-Expand(secret, "PSK_ACCESS" || sha256(transcript), 32)`,
   and the ticket record body is appended to the transcript.
3. sequence 3, handshake message `0x14`: must equal
   `HMAC(HKDF-Expand(secret, "server finished", 32), sha256(transcript))`.
   The client answers with the same construction under `"client finished"`,
   sealed at handshake sequence 1.

Application keys:

```text
traffic(HKDF-Expand(secret, "expanded secret" || sha256(transcript), 32),
        "application data key expansion", transcript)
```

The session is then proved with a NOOP: `pack_longlink(6, u32::MAX, &[])` sealed
at application sequence 2; the reply is opened at sequence 4 and must be command
`0x3b9aca06`, sequence `u32::MAX`, empty payload. Counters become 3 / 5.

### 1.3 Long link

```text
total_len BE(4) || 00 10 || 00 01 || command BE(4) || sequence BE(4) || payload
```

Used for push; this implementation does everything else over the short link.

### 1.4 Short link

```text
hello body = section( 01 | f1 04 LE | 01 | 00 a8 | random(32) | now BE(4) | section(01 | ext) )
ext        = section( 00 0f | 01 | section(ticket) )
ticket     = kind | lifetime BE(4) | sized(empty) | reserved BE(4) | sized(12) | sized(opaque)
keys       = HKDF-Expand(access_psk, "early data key expansion" || sha256(hello), 28)
             -> key[0..16], iv[16..28]      (AES-128-GCM IV is the tail of this key schedule)
route      = section( sized(path) || sized(host) || section(payload) )
body       = frame(0x19, hello)
             || seal(0x19, extensions, seq 1)
             || seal(0x17, route chunks, seq 2..)
             || seal(0x15, section(00 01 01))
extensions = section( 08 | section( 01 | section( 00 12 | now BE(4) ) ) )
```

Carrier is **plaintext HTTP/1.1 on port 80**:

```text
POST /mmtls/<hex(random 4)> HTTP/1.1
Host, User-Agent: MicroMessenger Client, Content-Type: application/octet-stream,
Upgrade: mmtls, Accept: */*, Cache-Control: no-cache, Connection: close
```

Reply: record 0 is the server hello (must select `0xa8`, empty extensions),
record 1 is the Finished record (HMAC under `"server finished"`, transcript =
`hello || extensions || server hello body`), records 2..n-2 are the payload, and
the last record is the alert `section(00 01 01)`.

## 2. Business envelope

### 2.1 Request header

```text
bf | flags u16 LE | tail | encrypted body
flags      = (header_len << 2) | compression | (cookie_len << 8) | (mode << 12)
             header_len <= 63, compression 1 zlib 2 none, mode 5 | 12 | 13
tail       = client_version BE(4) | uin BE(4) | cookie | varint cgi
             | varint original_len | varint pre_encryption_len | varint key_version
             | varint cert_version(39) | varint checksum | ff | varint notice_id
             | 00 00 | varint 0 | sequence BE(2)
```

A **response** header differs: the `client_version | uin` pair is replaced by
`return_code BE(4) | 00 00 00 00`, so `split` reads the return code at
`base+2..base+6` and the cookie at `base+10`. Everything after that is the same.

* `checksum` = Adler-32 style fold of `md5(len BE(4) || md5(uin BE(4)))` chained
  with the plaintext, modulus 65521.
* `notice_id` = the native `notice.rs` hash of the *ciphertext*, magic `0x63…`.

### 2.2 Modes

| mode | payload | key |
| --- | --- | --- |
| 12 | prelogin ECDH envelope | derived per request |
| 5 | AES-128-CBC + PKCS#7, body zlib-compressed when smaller | `session_key` (16) |
| 13 | AES-192-GCM, wire form `body ‖ iv(12) ‖ tag(16)` | `request_key` |

`response_key` (or `session_key`) opens a reply; inability to open one is a hard
error, not a retry.

### 2.3 Prelogin envelope (mode 12)

```text
prefix    = "1415" || client_ephemeral_point
aad       = sha256(prefix)
shared    = sha256(ECDH(P-256, pinned_point))
random32  = random(32)
enc_random= seal(random32, shared[0..24], aad)
derived   = HKDF-Expand(HMAC("security hdkf expand", random32), aad, 56)
payload_aad = sha256(prefix || enc_random || auth_block)
enc_payload = seal(request, derived[0..24], payload_aad)
request   = {1: 1, 2: {1: 415, 2: point}, 3: enc_random, 4: auth_block, 5: enc_payload}
```

The reply's `{1: {1: 415, 2: server_point}, 2: credential, 3: ciphertext, 4: sig}`
is verified: for credential 1 the ECDSA signature over
`sha256(enc_payload || ciphertext)` must pass, and the payload is opened with
`sha256(ECDH(local, server_point))[0..24]` under
`aad = sha256(derived[24..] || request || "415" || server_point || "1")`.

Pinned business ECDH points and signature keys: region 1 → version 10014,
region 2 → 50005.

## 3. CGI table

Prelogin (mode 12, all on the short link):

| cgi | path |
| --- | --- |
| 502 | `/cgi-bin/micromsg-bin/getloginqrcode` |
| 503 | `/cgi-bin/micromsg-bin/checkloginqrcode` |
| 252 | `/cgi-bin/micromsg-bin/secmanualauth` |
| 763 | `/cgi-bin/micromsg-bin/secautoauth` |
| 22312 | `/cgi-bin/micromsg-bin/extdeviceuploadlaninfo` |

Authenticated (mode 5/13):

| cgi | path | used for |
| --- | --- | --- |
| 138 | `newsync` | NewSync page |
| 851 | `initcontact` | contact bootstrap pages |
| 182 | `getcontact` | contact detail, 1–2 identities per call |
| 551 | `getchatroommemberdetail` | group roster |
| 518 | `heartbeat` | keepalive |
| 522 | `newsendmsg` | send a message |
| 282 | `logout` | logout |
| 379 | `getcdndns` | CDN credentials and endpoints |
| 110 | `uploadmsgimg` | submit an image |
| 149 | `uploadvideo` | submit a video |
| 127 | `uploadvoice` | submit a voice note (multi-range) |

`BaseRequest = {1: 0x00, 2: uin, 3: device_id(16), 4: client_version(int32),
5: device_type, 6: task}` — `task` 0 for most, 1 in `manualauth`, 12 in
`autoauth`.

**There are two unrelated numbering tables** (see ANALYSIS §3). These are the
legacy ids that go in the mm header; the client's own config uses different
numbers for long-link envelope commands.

## 4. Login

```text
502 getloginqrcode   -> {2: PNG, 3: identifier, 4: scalar, 5: notify_key}
503 checkloginqrcode <- {1: Ret, 3: {1: SKBuffer ciphertext, 2: varint}}
                        plaintext = AES-CBC-open(ciphertext, key=iv=notify_key)
                        status 0 pending, 1 scanned, 2 approved
                        field 17 -> risk extension, inner field 1 == 11 => LAN challenge
252 secmanualauth    -301 -> switch IDC hosts, retry once, same request bytes
```

* a LAN challenge is **not** approval: answer 22312 once, drop credentials, stay
  `Scanned`
* `AuthSect.field 3` is the session key, CBC-wrapped with `md5(P-224 ECDH x)`
  when flag bit `0x4` is set; fields 4/10/23/24 give the auto-auth token,
  key-info and the main keys
* `-2007` / `-2008` mean the QR expired

## 5. Messages

`newsendmsg` nests one item `{1: {1: destination}, 2: content, 3: msg_type,
4: created_at, 5: client_message_id, 6: msg_source}`. `client_message_id` is
`SuperFastHash` of a task string; it is a scheduling hash, not server dedup.

Sync command id 5 is an `AddMsg`: `{2: from, 3: to, 4: Type, 5: content,
9: create_time, 12: NewMsgId}`. `Type 51` is a *read control*, not a message —
`{op id, username, name=lastMessage, arg{messageSvrId, MsgCreateTime}}` with
ops 2/5 clearing that thread's unread count.

## 6. Media

The CDN is plaintext HTTP/1.1 on **port 443** to an IPv4 endpoint from
`getcdndns`, with a body of `u32be(len) ‖ bytes` pairs sorted bytewise by key.
Payloads are AES-128-ECB/PKCS#7 under a per-object key that the recipient
learns from the message XML. `touser` = `"@cdn2_" || hex(AES-CBC(destination,
key=iv="wxusrname2016cdn"))`. Small objects go to `/uploadv3` in 65 536-byte
chunks; `filetype` is 1 original, 2 standard, 3 thumbnail, 4 video.

Voice is different: `uploadvoice` carries the SILK bytes inline, 32 KiB per
range, with the message id threaded from the first reply. **Its return code is
in field 10**, not field 1.

## 7. Traps that cost real time

1. The handshake transcript is built from record **bodies**, not framed records.
2. `long.weixin.qq.com` resolves to addresses that are not equally reachable;
   walk them instead of trusting the first.
3. Two CGI numbering tables; do not mix them.
4. A response header is 8 bytes longer than a request header.
5. `uploadvoice` puts its return code in field 10.
6. A LAN challenge is not approval.
7. `-301` means "change IDC", and the retry must reuse the request bytes.

## The CGI number in the header is advisory (verified live)

The service dispatches a short link on the **URL path**. The number in the
business header is not what routes: a getloginqrcode labelled 232, 999 or
1 all reach the same CGI and return a usable challenge, and every reply comes
back labelled 502 - the service's own canonical number for that path.

This matters twice. It means the id table cannot break the short link (both are
sent anyway), and it means a reply whose number differs from the request's is
still the reply to that request, so the decoder must not reject it. Only the
encryption mode is binding, because that is what the payload is sealed with.

examples/cgi_dispatch_probe.rs reproduces the experiment; it needs no login.

## Refusals explain themselves

A refused secmanualauth is not a bare number: inside the BaseResponse at
field 1, field 2 is a message whose field 1 is an XML document with the reason in
a Content CDATA. Verified live by sending the call with fabricated credentials,
which really does return -5 plus

    <e><ShowType>1</ShowType><Content><![CDATA[账号名输入有误，请重新输入。]]></Content><Action>2</Action></e>

wire::auth_error_text extracts it and the login error carries it. The same
probe shows the call parses far enough for the service to look the account up,
which is what validates the auth block layout.

examples/login_probe.rs also probes pushloginurl (654, answers -2017 with a
fabricated token) so both of these paths are known to exist before they matter.
