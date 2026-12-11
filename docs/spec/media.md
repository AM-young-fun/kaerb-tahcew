# WeChat 4.x native media slice — byte-exact reimplementation spec


> **On the numbers below.** They are the reference implementation's table. The
> installed client ships its own, which disagrees on every call it lists, and routing
> is by path - so neither is wrong and both work. Read
> [../CGI-NUMBERS.md](../CGI-NUMBERS.md) before "fixing" one of these to match, and
> `scripts/cgi-table.ps1` will print the client's table beside ours.
Scope: the `micromsg` + `MMTLS` native slice that (a) uploads media to the WeChat CDN and
(b) submits the resulting message metadata, for **send image**, **send video**,
**send voice note (SILK)** and **send generic file**, to a single contact and to a
group/chatroom.

Reference profile: Linux client `4.1.13.26`, `DeviceProfile.client_version = -227271398`,
`device_type` free-form (fixture: `UnifiedPCLinux synthetic x86_64`), `device_id` 16 bytes.

Sources read: `media_send.rs`, `media.rs`, `large_file.rs`, `file_upload.rs`,
`upload_source.rs`, `download_routes.rs`, `cdn_dns.rs`, `large_cdn_config.rs`,
`silk.rs`, `silk_bridge.c`, `proto*`, `wire.rs`, `business.rs`, `mmtls.rs`,
`errors.rs`, `crypto/mod.rs`, `xml.rs`, `fixtures/synthetic-media-wire.json`,
and the installed client's `net/host/cgi-mapping_-229367541.xml` (newest, 2026-12-05).

Everything below is literal. Where the reference only has numbers and the meaning is
inferred from usage, it is marked **[inferred]**. Where the reference is ambiguous,
it is marked **[ambiguous]** and a reading is given. Disagreements with the installed
client's own config are collected in §9.

---

## 0. Notation

`p::uint(n,v)` = protobuf field `n`, wire type 0 (varint), value `v`.
`p::int32(n,v)` = same encoding, value is `v as i64 as u64` (negative values are 10-byte varints).
`p::bytes(n,b)` = wire type 2, length-delimited.
`p::message(&[..])` = raw concatenation of the parts; the caller wraps it with `p::bytes` if it is a sub-message.
`p::buffer(b)` = `p::uint(1, len(b)) ++ p::bytes(2, b)` — a `SKBuiltinBufferT`-shaped wrapper.
`sk(s)` = `p::bytes(1, s)` — a `SKBuiltinStringT`-shaped wrapper used as a sub-message.

Field order in every table is the **literal write order**, not ascending field number.
Sub-messages are written where they appear; each nested table describes the inner bytes.

CDN bodies are not protobuf: see §5.1.

---

## 1. Transport layer (needed before any media byte can be placed)

### 1.1 Which carrier

Every authenticated request of this slice is carried by the **short-link HTTP exchange**:
one `POST http://{short_host}:80/mmtls/{8 random hex chars}` whose body is an MMTLS
early-data record stream. There is no persistent-socket business write in this slice.

The MMTLS **ticket** used for early data is obtained from a handshake opened against
`state.long_host` on **TCP port 80** (plaintext MMTLS, version `0xf104`). So, per request:

1. `AsyncSession::connect(long_host, timeout, receive_budget, streams, clock)` — full
   MMTLS handshake (client hello `0x16`, key share ext `0x10` with two P-256 shares with
   key ids 5 and 6 and `extra = 00000000 02 00000005 000003e8`, random 32, unix time,
   version `0xf104` LE, cipher suite `0xc02b`); server hello, certificate (pinned ECDSA),
   tickets, finished. The first ticket is cached (`ShortLinkCache`, keyed by host,
   reusable while `now - issued < min(ticket.lifetime - 60 s, 3600 s)`).
2. Build the request packet (§1.3), then
   `route = u32be(len) ++ [u16be(len(path)) ++ path ++ u16be(len(host)) ++ host ++ u32be(len(payload)) ++ payload]`
   where `host = state.short_host` and `payload = packet`.
3. Emit records with a key schedule derived from the ticket:
   `early_keys = HKDF-Expand(access_psk, "early data key expansion" ++ sha256(hello), 28)`;
   record = `kind(1) ++ 0xf104(2, BE) ++ u16be(len(body)) ++ body`.
   Sequence numbers start at 0: `0x19` client-hello, `0x19` sealed extensions, then
   `0x17` sealed data records (sequence 2, 3, …) chunked at **65519** plaintext bytes,
   then `0x15` sealed close = `section(&[0,1,1])`.
   `seal` = AES-GCM with `key=early_keys[..16]`, nonce = `iv ^ seq_be` at bytes 4..12,
   AAD = `seq_be(8) ++ record header(5)`, output `header ++ ciphertext ++ tag(16)`.
   (This is transport-level; the *business* encryption is separate, §1.3.)
4. Headers on the POST: `Content-Type: application/octet-stream`,
   `User-Agent: MicroMessenger Client`, `Upgrade: mmtls`, `Accept: */*`,
   `Cache-Control: no-cache`, `Connection: close`. Response must be HTTP 200 and
   ≤ `MAX_MESSAGE_BYTES`; body is parsed as a §1.4 envelope.

Route validation: path must start with `/cgi-bin/micromsg-bin/` and contain only
`[A-Za-z0-9/-]`, or be one of the four exact extra routes
(`mm_ilink_cloud_app_auth`, `receivewxhb`, `openwxhb`, `qrydetailwxhb`).

**Ambiguity:** the reference hands the *long* host to the handshake and the *short* host
to the POST, even for CGIs the installed client classifies as long-link (§9.2). Read it
literally; do not "fix" it if you want byte-identical behaviour against servers that
accept both.

### 1.2 CGI id

`cgi` is a `u16` written as a varint into the packet header (§1.3). The value per call is
given in each section below. It must also be echoed by the response, or the reply is
rejected.

### 1.3 Business packet (request)

Header length `L = len(tail) + 3` must be ≤ 63.

```
packet = [0xbf] ++ u16le(flags) ++ tail ++ encrypted
flags  = (L << 2) | compression | (len(cookie) << 8) | (encryption << 12)
```

`tail` (in order):

| # | bytes | value |
|---|---|---|
| 1 | 4 BE | `client_version` (i32 bits of -227271398) |
| 2 | 4 BE | `uin` (u32) |
| 3 | var | `cookie` (≤ 15 bytes; omitted ⇒ empty ⇒ cookie length 0) |
| 4 | varint | `cgi` |
| 5 | varint | `original_length` = plaintext request length |
| 6 | varint | `pre_encryption_length` = length of the bytes actually encrypted |
| 7 | varint | `key_version` = 0 |
| 8 | varint | `cert_version` = 39 |
| 9 | varint | `checksum` |
| 10 | `0xff` | marker |
| 11 | varint | `notice_id` |
| 12 | `0x00 0x00` | fixed |
| 13 | varint | 0 |
| 14 | 2 BE | `sequence` (random u16) |

`checksum` (custom adler-style, `a` starts at 1, `b` at 0, modulus 65521, result `b<<16|a`)
over `md5(u32be(len(payload))) ++ md5(u32be(uin))` followed by the **plaintext** payload.

`notice_id = notice_from_md5_hex(hex(md5(encrypted)))`, where `notice_from_md5_hex` is a
fixed wrapping-u64 expression over the 32 ASCII hex digits (three published vectors:
`"0000…0" → 1661168143`, `"ffff…f" → 1667433512`, `"0123456789abcdef0123456789abcdef" → 1663058469`).

Encryption mode (per call, decided by the account state, not by the CGI):

| condition | `encryption` byte | body transform |
|---|---|---|
| `request_key` and `response_key` both present (24 bytes each) | `13` | `envelope_seal(body, request_key, aad="", iv=random12)` = AES-192-GCM over `deflate(plain)`; output `ciphertext ++ iv(12) ++ tag(16)`; `compression = 2` (no compression flag, wire flag) |
| otherwise (`session_key`, 16 bytes) | `5` | `aes_128_cbc_encrypt(key=session_key, iv=session_key, PKCS#7)`; if `deflate(plain)` is strictly smaller, send the deflate with `compression = 1`, else send plain with `compression = 2` |

Reply encryption key: `response_key` in mode 13, `session_key` in mode 5.

### 1.4 Business packet (reply)

Parsed as (`0xbf` prefix optional; if present it is skipped and trailing extension bytes
are tolerated):

```
[0xbf?] ++ u16le(flags) ++ i32be(return_code) ++ u32be(uin) ++ cookie ++
varint(cgi) ++ varint(original_length) ++ varint(pre_encryption_length) ++
varint(key_version) ++ varint(cert_version) ++ body
```
`header_len = (flags >> 2) & 63`, `cookie_len = (flags >> 8) & 15`. When there is no
`0xbf` prefix the header must end exactly after the five varints.

Rejection checks on every reply, in this order:
1. `return_code != 0` ⇒ fatal (`Service::NativeEnvelope`, message label "Native envelope returned N").
2. `envelope.cgi == request cgi`, `envelope.encryption == request mode`, `compression ∈ {1,2}` — else fatal.
3. After decryption, `len(body) == pre_encryption_length` and, after inflation if
   `compression == 1`, `len(plain) == original_length` — else fatal.
4. `cookie` is adopted into account state when non-empty.

---

## 2. CGI inventory for this slice

| operation | reference cgi | reference path | request shape | installed-client `nettype` |
|---|---|---|---|---|
| send image | **110** | `/cgi-bin/micromsg-bin/uploadmsgimg` | flat (§3.1) | `1` = short |
| send video | **149** | `/cgi-bin/micromsg-bin/uploadvideo` | flat (§3.2) | `1` = short |
| send voice | **127** | `/cgi-bin/micromsg-bin/uploadvoice` | flat, multi-range (§3.3) | `3` = **long** (as `19`) |
| send file (final) | **222** | `/cgi-bin/micromsg-bin/sendappmsg` | `BaseRequest` + `AppMsg` (§3.4) | `3` = **long** (as `107`) |
| file upload reservation | **6691** | `/cgi-bin/micromsg-bin/sendfileuploadmsg` | `BaseRequest` + 6 fields (§3.5) | absent from file |
| CDN credentials | **379** | `/cgi-bin/micromsg-bin/getcdndns` | `p::bytes(1, BaseRequest)` only | absent from file |
| CDN upload (small) | n/a (HTTP) | `POST /uploadv3` on `http://{cdn_ip}:443` | key/value body (§5) | n/a |
| CDN upload (large) | n/a (HTTP) | `POST /cdn/{uin}/{seq}/{ft}/apply\|uploadblock\|fin\|complete` | key/value body (§5.5) | n/a |
| CDN readback | n/a (HTTP) | `POST /downloadbig` | key/value body (§5.6) | n/a |

`BaseRequest` prefix used by every `micromsg` request in this slice:

```
p::bytes(1, &[0x00])
p::uint (2, uin)
p::bytes(3, device_id /*16 bytes*/)
p::int32(4, client_version /* -227271398 */)
p::bytes(5, device_type)
p::uint (6, task /* 0 for all media calls */)
```
`task = 0` for image, video, voice, file, reservation and `getcdndns`.

Group vs single contact: **no request difference at all.** The only thing that changes is
the destination string (`wxid_…` / `filehelper` for a contact, `…@chatroom` for a group),
which is used as the app-message `ToUserName`, the voice `destination`, and the CDN
`touser`/`chatid` (§5.2). `wxchattype` stays `0` for both.

---

## 3. Message submission per media kind

### 3.1 Send image — CGI 110, `/cgi-bin/micromsg-bin/uploadmsgimg`

Preconditions enforced before encoding: `standard`, `thumbnail` and optional `original`
descriptors valid (`aes_key.len()==16`, `0 < plaintext_bytes ≤ 25 MiB`, `expected_bytes`
and `expected_md5` agree with the descriptor); if `original` is present its `aes_key` must
equal `standard.aes_key`; `thumbnail.width/height` must be present and `1..=8192`;
`destination` ≤ 512 bytes, `client_id` ≤ 4096 bytes.

Request, in literal write order:

| field | call | meaning |
|---|---|---|
| 1 | `p::bytes` | `BaseRequest` (§2) |
| 2 | `p::bytes(1, client_id)` | `sk`: client image id |
| 3 | `p::bytes(1, own_username)` | `sk`: from user |
| 4 | `p::bytes(1, destination)` | `sk`: to user |
| 5 | `p::uint` | thumbnail plaintext byte length **[inferred: thumb data len]** |
| 6 | `p::uint` = 0 | constant |
| 7 | `p::uint` | thumbnail plaintext byte length again |
| 8 | `p::bytes(&p::buffer(&[]))` | empty buffer (`SKBuiltinBufferT{1:0,2:""}`) |
| 9 | `p::uint` = 3 | constant |
| 11 | `p::uint` | 1 if an original is offered, else 0 |
| 12 | `p::int32` = 2 | constant |
| 13 | `p::int32` = 0 | constant |
| 15 | `p::bytes` | original CDN file id, empty if no original |
| 16 | `p::bytes` | standard CDN file id |
| 17 | `p::bytes` | lowercase hex of the **main** aes key (32 ASCII chars; main = original if present else standard) |
| 18 | `p::int32` = 1 | constant |
| 19 | `p::int32` | original plaintext byte length, 0 if none |
| 20 | `p::int32` | standard plaintext byte length |
| 21 | `p::bytes` | thumbnail CDN file id |
| 22 | `p::int32` | thumbnail plaintext byte length |
| 23 | `p::int32` | thumbnail **height** (before width) |
| 24 | `p::int32` | thumbnail **width** |
| 25 | `p::bytes` | lowercase hex of the thumbnail aes key |
| 27 | `p::bytes` | lowercase hex md5 of the **main** plaintext |
| 28 | `p::uint` = 0 | constant |
| 30 | `p::uint` = 0 | constant |
| 36 | `p::uint` = 0 | constant |
| 41 | `p::uint` = 0 | constant |

Reply fields read (in this order — the whole range 1..=13 is decoded first, then):

| field | check |
|---|---|
| 1 | `BaseResponse{1:retcode}` — non-zero ⇒ `Rejected(retcode)`, stop |
| 2, 6, 7, 8, 9 | must be varints that fit `u32` |
| 3, 4, 5 | sub-messages whose field 1 must decode; `3==client_id`, `4==own_username`, `5==destination` for `ServerAccepted`, else `NeedsReview` |
| 10 | server message id, must be non-zero or the call errors |
| 11, 12, 13 | must decode as bytes if present |

### 3.2 Send video — CGI 149, `/cgi-bin/micromsg-bin/uploadvideo`

Preconditions: `video` and `thumbnail` descriptors valid; `play_seconds > 0`; thumbnail
dimensions present, `1..=8192`; optional `original` bounded by
`MAX_VIDEO_SOURCE_BYTES` (512 MiB) — its `md5` and `file_id` are then required.

Request, literal order:

| field | call | meaning |
|---|---|---|
| 1 | `p::bytes` | `BaseRequest` |
| 2 | `p::bytes(client_id)` | **not** wrapped in `sk` here |
| 3 | `p::bytes(own_username)` | |
| 4 | `p::bytes(destination)` | |
| 5 | `p::uint` | thumbnail plaintext length |
| 6 | `p::uint` = 0 | |
| 7 | `p::bytes(&p::buffer(&[]))` | empty buffer |
| 8 | `p::uint` | video plaintext length |
| 9 | `p::uint` = 0 | |
| 10 | `p::bytes(&p::buffer(&[]))` | empty buffer |
| 11 | `p::uint` | `play_seconds` |
| 12 | `p::uint` = 1 | |
| 13 | `p::uint` = 0 | |
| 14 | `p::uint` = 0 | |
| 15 | `p::bytes(&[])` | empty |
| 16 | `p::bytes` | video CDN file id |
| 17 | `p::bytes` | hex video aes key |
| 18 | `p::int32` = 1 | |
| 19 | `p::bytes` | thumbnail CDN file id |
| 20 | `p::int32` | thumbnail plaintext length |
| 21 | `p::int32` | thumbnail **height** |
| 22 | `p::int32` | thumbnail **width** |
| 23 | `p::bytes` | hex thumbnail aes key |
| 26 | `p::bytes` | hex md5 of the video plaintext |
| 37 | `p::bytes(&[])` | empty |
| 38 | `p::uint` = 0 | |
| 48 | `p::bytes` | *only if `original` present*: hex md5 of original plaintext |
| 49 | `p::bytes` | *only if `original` present*: original CDN file id |
| 50 | `p::bytes` | *only if `original` present*: hex original aes key |
| 51 | `p::uint` | *only if `original` present*: original plaintext length |

Fields 48..51 come from a separate serializer path in the Linux build
(`0x7d094d8..0x7d0954a`) and are emitted after field 38, keeping the ascending order.

Reply: `retcode = BaseResponse`, non-zero ⇒ `Rejected`; fields 3, 4, 5 must be `u32`;
field 6 is the server message id (non-zero required); fields 2, 7, 8 are optional strings
compared against `client_id` — only used to set `client_id_matches`.

### 3.3 Send voice (SILK) — CGI 127, `/cgi-bin/micromsg-bin/uploadvoice`

Preconditions: `destination` ≤ 512; `client_id` ≤ 128, `len ≥ 16`, all bytes
`[A-Za-z0-9_-]`; `created_at > 0`; `1 ≤ duration_ms ≤ 60000`; `12 ≤ len(encoded) ≤
456010`; `encoded[0] == 0x02`; `encoded[1..10] == b"#!SILK_V3"`.

Chunking: `VOICE_UPLOAD_CHUNK_BYTES = 32768`. Range `i` covers
`[i*32768, min((i+1)*32768, len))`. `request_count = ceil(len/32768)`. `is_final` is true
only for the last range. **Every range is submitted exactly once** (no automatic resend
after a failure — an error post-submission is an uncertain outcome).

Request per range, literal order:

| field | call | meaning |
|---|---|---|
| 1 | `p::bytes(own_username)` | |
| 2 | `p::bytes(destination)` | contact or `…@chatroom` |
| 3 | `p::uint` | range offset (`0`, `32768`, …) |
| 4 | `p::uint` | range length (last range may be short) |
| 5 | `p::bytes(client_id)` | identical on every range |
| 6 | `p::uint` | **only on ranges after the first**: server message id returned by an earlier range |
| 7 | `p::uint` | `duration_ms` |
| 8 | `p::bytes(&p::buffer(chunk))` | this range's SILK bytes |
| 9 | `p::uint` | 1 only on the final range (end flag) |
| 10 | `p::bytes(&BaseRequest)` | |
| 11 | `p::uint` = 0 | |
| 13 | `p::uint` = 4 | voice format = SILK |
| 15 | `p::uint` = 0 | |
| 16 | `p::uint` = 0 | |
| 17 | `p::uint` | `created_at` |
| 18 | `p::bytes(&p::buffer(client_id))` | **only on the first range** (offset 0) |
| 21 | `p::bytes(&[])` | empty, always last |

Reply, non-final ranges: field 10 is `BaseResponse`; its field 1 is the code. Non-zero
code ⇒ `Rejected` (upgraded to `NeedsReview` if a prior range was already accepted).
Fields 1..=13 must typecheck as `(1|2|6|10 → bytes)` / `(3|4|5|7|8|9|11|12|13 → varint)`.
Field 9 must be 0 (server says "more expected"). Fields 3,4,5,7,8,9 must fit `u32`.
Field 7, if non-zero, is captured as the server message id and must never change.
Field 12, if non-zero, is captured as the future `new_msg_id` and must never change.

Reply, final range: same typecheck; `code` from field 10; non-zero ⇒ `Rejected`; fields
3,4,5,7,8,9 must be `u32`; field 12 must be non-zero (server message id);
exactly **one** of fields 1, 2, 6 must equal `client_id` for `ServerAccepted`, otherwise
`NeedsReview`. A changed `new_msg_id` versus an earlier reply also forces `NeedsReview`.

### 3.4 Send file — CGI 222, `/cgi-bin/micromsg-bin/sendappmsg`

`client_id` ≤ 1024; `destination` ≤ 512; `created_at > 0`; file name a single component
≤ 255 bytes without `/`, `\`, control chars, not `.`/`..`. Files with
`plaintext_bytes > 26214400` **require** a reservation (§3.5) — without one the descriptor
bound check fails.

App message (written into outer field 2), literal order:

| field | call | meaning |
|---|---|---|
| 1 | `p::bytes(own_username)` | FromUserName |
| 2 | `p::bytes(&[])` | AppId |
| 3 | `p::uint` = 0 | SdkVersion |
| 4 | `p::bytes(destination)` | ToUserName |
| 5 | `p::uint` = 6 | app-message type = file attachment |
| 6 | `p::bytes(content)` | the XML of §4.4 |
| 7 | `p::uint` | `created_at` |
| 8 | `p::bytes(client_id)` | MsgSource |
| 10 | `p::int32` = 1 | |
| 13 | `p::bytes(&[])` | |
| 14 | `p::bytes(&[])` | |
| 15 | `p::bytes(&[])` | |

Outer request, literal order:

| field | call | meaning |
|---|---|---|
| 1 | `p::bytes(BaseRequest)` | |
| 2 | `p::bytes(app message)` | |
| 5 | `p::bytes(hex md5 lowercase)` | file md5 |
| 6 | `p::uint` = 7 | **only if `plaintext_bytes > 26214400`** — big-file selector |
| 9 | `p::uint` = 0 | |
| 10 | `p::uint` = 0 | |
| 11 | `p::uint` = 2 | |

Reply: `retcode = BaseResponse`; non-zero ⇒ `Rejected`. Fields 5 and 7 must be `u32`;
field 9 is the server message id (non-zero required). Fields 2, 3, 4, 6, 10, 11, 13 are
optional strings, each checked to be UTF-8 and compared to `client_id`.

When a reservation was used, a second correlation pass runs: reply field 1 must decode
with `BaseResponse{1} == 0`, and fields **3 == own_username**, **4 == destination**,
**6 == client_id**, **10 == hex(aes_key)** must all match exactly, else the result is
`NeedsReview` (any of them missing/mismatched). `13` here is unrelated to the
`13` in the request.

### 3.5 File upload reservation — CGI 6691, `/cgi-bin/micromsg-bin/sendfileuploadmsg`

`destination` ≤ 256, `progress_client_id` ≤ 1024, both non-empty, no control chars. File
name a single component ≤ 255 bytes; `0 < plaintext_bytes ≤ 536870912`; md5 32 hex.

Inner message (outer field 5):

| field | value |
|---|---|
| 1 | file name as given |
| 2 | extension = substring after the last `.` (empty if none; a leading `.` gives empty) |
| 3 | md5, lowercased |
| 4 | `plaintext_bytes` |

Outer request: `p::bytes(1, BaseRequest)`, `p::bytes(2, destination)`,
`p::bytes(3, progress_client_id)`, `p::uint(4, 1)`, `p::bytes(5, inner)`,
`p::uint(7, 0)`, `p::uint(12, 0)`.

Reply: ≤ 64 KiB. `BaseResponse` non-zero ⇒ fatal error (`Service::FileUploadReservation`,
signed-32 report). Else field 2 = `file_upload_token` (must start with `v1_`, base64 body
must decode non-empty, ≤ 16384 bytes) and field 3 = `overwrite_newmsgid` (non-zero u64).
Both are echoed into the XML of §4.4; no client id is echoed by this reply.

Observed naming convention for the two client ids (test only, not enforced):
`progress_client_id = "{destination}_{created_at}_{n}"` and the final
`client_id = "{progress_client_id}_xwechat_1"`.

---

## 4. Metadata the recipient ends up with

The server composes the recipient-facing XML. The reference reconstructs it locally with
exactly these attribute names, values and order (`local_*_xml`, wrapped in `<msg>…</msg>`
by `local_*_xml`; the bare element for image/video/voice and the `<msg>` wrapper for file).

### 4.1 image
`<msg><img aeskey encryver="1" cdnbigimgurl cdnmidimgurl cdnthumburl cdnthumbaeskey md5 hdlength length cdnthumblength cdnthumbwidth cdnthumbheight/></msg>`
- `aeskey` = hex key of original-or-standard (main)
- `cdnbigimgurl` = original file id (empty when no original), `hdlength` = 0 then
- `cdnmidimgurl` = standard file id, `length` = standard plaintext length
- `cdnthumburl`, `cdnthumbaeskey`, `cdnthumblength`, `cdnthumbwidth`, `cdnthumbheight` from the thumbnail
- `md5` = md5 of the main plaintext
Recipient message type: **3**.

### 4.2 video
`<msg><videomsg aeskey cdnvideourl length md5 playlength cdnthumburl cdnthumbaeskey cdnthumblength cdnthumbwidth cdnthumbheight [cdnrawvideourl cdnrawvideoaeskey rawlength rawmd5]/></msg>`
`playlength` = `play_seconds` (must be > 0). The four bracketed attributes appear only
when an original is offered, and are then **required to be present and consistent**.
Recipient message type: **43**.

### 4.3 voice
`<msg><voicemsg voiceformat="4" length="{len(encoded)}" voicelength="{duration_ms}" endflag="1"/></msg>`
`length` is the full encoded SILK byte count, `voicelength` is the duration in ms (both
bounds re-checked: `≤ 456010`, `1..=60000`). Recipient message type: **34**.

### 4.4 file
`<appmsg appid="" sdkver="0">` then, in order:
`<title>{filename}</title>`, `<des></des>`, `<action></action>`, `<type>6</type>`,
`<showtype>0</showtype>`, `<soundtype>0</soundtype>`, `<mediatagname></mediatagname>`,
`<messageext></messageext>`, `<messageaction></messageaction>`, `<content></content>`,
`<contentattr>0</contentattr>`, `<url></url>`, `<lowurl></lowurl>`, `<dataurl></dataurl>`,
`<lowdataurl></lowdataurl>`, then `<appattach>` containing
`<totallen>{plaintext_bytes}</totallen>`, `<attachid>@cdn_{file_id}_{hex_aeskey}_1</attachid>`
(empty `attachid` when no reservation), `<emoticonmd5></emoticonmd5>`,
`<fileext>{extension}</fileext>`, `<cdnattachurl>{file_id}</cdnattachurl>`,
`<aeskey>{hex key}</aeskey>`, `<encryver>1</encryver>` (`0` when a reservation was used),
then `<overwrite_newmsgid>` and `<fileuploadtoken>` inside `<appattach>` when a
reservation was used; `</appattach>`, then `<extinfo></extinfo>`,
`<sourceusername></sourceusername>`, `<sourcedisplayname></sourcedisplayname>`,
`<thumburl></thumburl>`, `<md5>{md5}</md5>`, `<statextstr></statextstr>`, `</appmsg>`,
then `<fromusername>{sender}</fromusername>`.
Recipient message type: **49** (app message) with app-message type **6**.

Escaping: text nodes are XML-escaped (`& < > " '`), invalid XML control chars are dropped,
`\n \r \t` inside *attributes* become `&#10; &#13; &#9;`. Empty elements are written as
`<x></x>` (open+close), never self-closing, at top level of the appmsg body; the four
`videomsg`/`img` forms are self-closing `<…/>`.

**[ambiguous]** The reference's own comment states these are *local cache records*, "not a
claim that a server returned this exact XML spelling". For byte-exactness on the wire only
§3 matters; §4 matters if you re-render cached messages.

---

## 5. CDN upload pipeline

Plaintext **HTTP/1.1 over TCP 443** (not HTTPS): `POST http://{cdn_ip}:443{path}` with
headers `Accept: */*`, `Content-Type: application/octet-stream`,
`User-Agent: MicroMessenger Client`, `C-Seq: {seq}`, plus `Connection: close` when the
attempt follows a retry. Reply body ≤ 2 MiB.

### 5.1 Body encoding

`CdnFields = BTreeMap<String, Vec<u8>>` — keys sorted **byte-wise ascending**, each pair
written as `u32be(len(key)) ++ key ++ u32be(len(value)) ++ value`. Keys are
`[A-Za-z0-9_-]`, ≤ 128 bytes; values ≤ 2 MiB; ≤ 2048 fields; whole body ≤ 2 MiB.
Sort order therefore puts `_` (0x5F) after digits/uppercase and before lowercase
(`file_format` sorts before `filedata`, `mid_format` before `midimgchecksum`).

### 5.2 Hosts, credentials, routing

1. `POST /cgi-bin/micromsg-bin/getcdndns` (CGI **379**), request body =
   `p::bytes(1, BaseRequest)` only. Reply: `BaseResponse` must be 0; then
   - field 2 = `CDNDnsInfo` (chat group), fields 1=version, 2=uin (must equal account uin),
     6 = repeated endpoint records `{1: IPv4 as ASCII}`, 8 = `SKBuiltinBuffer` auth key.
   - field 7 = safe CDN group with the same layout; field 6 = a `SKBuiltinBuffer` holding a
     route table `{1: version, 2: safe uin, 3: province, 4: city, 5: isp,
     7: repeated endpoint configs, 8: repeated rules}`; each config
     `{1:id, 2: front_id, 3: ipv4 (int32 LE of the four octets), 7: repeated ports, 8: auth}`,
     each rule `{1: seq, 2: biz, 3: app, 4: file_type, 5: op, 6: proid}`.
   - Route selection for large files: `biz=1, app=1`, `file_type` **7** (upload) or
     **4** (video download), `op` **1** (upload) / **2** (download); the rule's `proid`
     joins the config `id`; the selected config's port list must contain 443.
   - `CdnConfig` = `{version, uin (safe uin for routing), client_version = device
     client_version, client_os_type = device_type, auth_key, server_ips, front_id,
     location{province,city,isp}}`. Every endpoint must be public IPv4; ≤ 32 endpoints.
   - The multiphase path (**`location` must be `Some`**) only comes from the safe group.
2. Endpoints are de-duplicated in order; a preferred-index atomic remembers the last
   successful endpoint for the whole client.

### 5.3 Keys and crypto

- `aes_key`: 16 random bytes, one per upload object (image: **one shared key** for
  original+standard+thumbnail; video: one for video+thumbnail).
- `file_key`: 32 lowercase hex chars (16 random bytes), one per object.
- Payload crypto: **AES-128-ECB with PKCS#7, always padding even when the plaintext is
  block-aligned**, so `len(ciphertext) == (len(plaintext)/16 + 1) * 16`.
- `touser` (`chatid` on the multiphase path) = `"@cdn2_" ++ hex(AES-128-CBC(key =
  iv = b"wxusrname2016cdn", plaintext = destination))`. No PKCS#7 choice: PKCS#7 is applied.
- `filemd5`/`rawfilemd5` = md5 of the **plaintext**; `filedatamd5`/`blockmd5` = md5 of the
  **ciphertext chunk**. `filekey`, `localname` (percent-escaped filename, unreserved set
  `A-Za-z0-9-_.!~*'()`), `totalsize` (ciphertext total), `rawtotalsize` (plaintext).
- Per-variant extras on the first chunk of an image/video: `thumbcrc` = adler32 with
  `a0=0,b0=0` over the thumbnail **plaintext**, `encthumbcrc` = same over the thumbnail
  **ciphertext**, `thumbdata` = thumbnail ciphertext, `rawthumbmd5` = md5 hex of thumbnail
  plaintext, `thumbfiletype = 3`, `hasthumb = 1`; `midimgchecksum` = adler32 over the
  standard **ciphertext**, `midimgmd5`, `midimgdata`, `midimgrawsize`,
  `midimgtotalsize`, `imgwidth`, `imgheight`, `file_format = 0`, `mid_format = 0`.

### 5.4 Small-object upload — `POST /uploadv3`

`UPLOAD_CHUNK = 65536` ciphertext bytes per request; `seq` starts at 1 and increments per
request; `rangestart = start`, `rangeend = start + len(chunk) - 1`. Requests =
`ceil(ciphertext_len / 65536)` (a 25 MiB−16-byte ciphertext is 400 requests; an empty file
still yields one 16-byte chunk). Thumbnail and mid-image ride inline in request 1.
Every request carries `filedata` = the chunk. Reply must give `retcode = 0`, echo `seq`,
`rangestart`, `rangeend` when present, and may carry `fileid`; `fileid` must be stable
across all chunks (≤ 4096 bytes, `[A-Za-z0-9-_@.+/=]`). Missing `fileid` after the last
chunk is an error.

Full key set written, sorted (image, first chunk — 50 keys):
`acceptdupack, advideoflag, apptype, authkey, blockmd5, clientostype, clientversion,
compresstype, enablehit, encthumbcrc, existancecheck, file_format, filedata, filedatamd5,
filekey, filemd5, filetype, hasthumb, imgheight, imgwidth, ipseq, largesvideo, lastretcode,
localname, mid_format, midimgchecksum, midimgdata, midimgmd5, midimgrawsize,
midimgtotalsize, nettype, nocheckaeskey, rangeend, rangestart, rawfilemd5, rawthumbmd5,
rawthumbsize, rawtotalsize, safeproto, seq, sourceflag, thumbcrc, thumbdata, thumbfiletype,
thumbtotalsize, totalsize, touser, ver, weixinnum, wxchattype`.
Continuation chunks (38 keys) are the same minus `file_format … midimgdata` and minus
`thumb*`, i.e. they keep `hasthumb=0, thumbtotalsize=0, rawthumbsize=0, encthumbcrc=0,
rawthumbmd5=""`. Video first chunk (43 keys) = the image-continuation set plus
`thumbcrc, thumbdata, thumbfiletype, thumbtotalsize` and with `smallvideoflag = 0`
instead of the `midimg*` group.

Fixed values: `ver = config.version`, `weixinnum = config.uin`, `clientversion`,
`nettype = 1`, `acceptdupack = 1`, `safeproto = 1`, `filetype = quality.filetype()`,
`wxchattype = 0`, `lastretcode = 0`, `ipseq = 0`, `largesvideo = 0`, `sourceflag = 0`,
`clientostype = device_type`, `authkey = config.auth_key`, `compresstype = 0`,
`nocheckaeskey = 1`, `enablehit = 0`, `existancecheck = 0`, `apptype = 0`,
`advideoflag = 0`, `thumbtotalsize = 0`, `rawthumbsize = 0`, `encthumbcrc = 0`,
`hasthumb = 0`.

`filetype` values: `Original=1, Standard=2, Thumbnail=3, Video=4, File=5, LargeFile=7`.

Carrier choice (`legacy_upload_path`): `/uploadv3` is only legal for
`kind != LargeFile`, `(kind != File || plaintext ≤ 26214383)` and
`ciphertext < 26214400`; otherwise the multiphase carrier is required. Original *video*
objects follow the same split at their own threshold (`ciphertext < 26214400` ⇒
`/uploadv3`, else multiphase).

### 5.5 Multiphase (large) upload

Paths: `POST /cdn/{config.uin}/{seq}/{filetype}/{phase}` with
`phase ∈ {apply, uploadblock, fin, complete}` and `filetype ∈ {4, 5, 7}` (the reader also
accepts `4|5|7` — video originals are type 4).

Shared fields on **every** phase (sorted):
`appid, authkey, bizid=1, city, clientostype, clientversion, expectappid=0,
expectbizid=0, expectfiletype=filetype, expectoptype=0, filekey, filetype, from=0,
frontid, ipseq=0, isp, lastretcode=0, nettype=1, optype=0, province, retrycnt=0, seq,
taskid, ver, waitsec=0, weixinnum`.

Steps:

1. **apply** — extra fields (sorted): `apptype=1, chatid=@cdn2_…, chatnum=1, cpr_0=0,
   ext_0=<extension>, format_0=0, num=1, prepare=0, rawfilemd5_0=<hex md5>,
   rawsize_0=<plaintext>, reqtype=0, size_0=<ciphertext total>, type=filetype,
   type_0=filetype`. Reply must have `retcode=0`, `hit=0`, `type==type_0==filetype`,
   `num=1`, `fin_0=0`; `blocksize_0 ∈ {512 KiB, 1 MiB}` and
   `ceil(total/blocksize_0) ≤ 1025`; `upinfo_0` opaque ≤ 64 KiB.
2. **uploadblock** — one request per block, at most **4 in flight** (out of order
   completion allowed). Extra fields: `alreadyupsize` (acknowledged bytes),
   `alreadyupbit` (bitmap, one bit per acknowledged block, covering the current 128-block
   group and at most its two preceding groups, i.e. 16 bytes per covered group),
   `upinfo`, `offset`, `blockmd5` (md5 of chunk), `blockdata`. Reply must echo
   `offset == this block's offset` and `fin == 0`; `etag` (≤ 8192) is collected.
3. **fin** — `upinfo` + `blocksum = len(etags)` + `etag_0 … etag_{n-1}` in block order.
   Reply's `upinfo` (≤ 64 KiB) becomes the final token.
4. **complete** — `type = filetype`, `num = 1`, `upinfo_0 = <finished upinfo>`.
   Reply `fileid` (≤ 8192, no control chars) is the uploaded object id.

Every phase re-checks `seq` echo and `ver == config.version` and `retcode == 0` before
use; a rejected phase is retried per §5.7.

### 5.6 Readback / verification

- Client-side, always: `PreparedUpload::validate` decrypts the whole ciphertext in 128 KiB
  steps and re-checks plaintext length, md5, sha256; `PreparedVariant::validate` re-decrypts
  each JPEG variant and re-checks dimensions, md5, sha256 and both adler32s.
- On the wire: `POST /downloadbig` with `seq = 1`, `rangestart = 0`,
  `rangeend = 524287`, `filetype = 7`, `downpicformat = 1`, `wxautostart = 0`,
  `wxmsgflag = ""`, `fileid = <returned file id>` plus the §5.2 shared fields. The reply's
  `rawfilesize` must equal the descriptor's expected size and `rawfilemd5` (when present)
  must equal the descriptor's md5; the decrypted prefix (512 KiB − 16 bytes) is returned
  for the caller to `memcmp` against its own bytes. Only `LargeFile` descriptors qualify.
- Download-side range geometry for reference: `chunk_bytes` 65536 (normal) or 512 KiB
  (large/large-video), up to 4 concurrent ranges, `rangestart`/`rangeend` per sequence,
  decryptor must be reset if key changes; final plaintext length must equal the advertised
  size and md5 unless the reply explicitly declares a server-selected representation
  (`istrans ∈ {13,999}` + `videoformat == 1` + `ver == 0`, or
  `rsppicformat == 1` + `substituteftype == 1` + JPEG `FF D8 FF` prefix).

### 5.7 Retry / qualification rules

- HTTP attempts per request: initial + 5 backoffs `150 ms, 400 ms, 1000 ms, 2000 ms,
  4000 ms` ⇒ **max 6**. The same exact body bytes are resent (the CDN only answers a
  repeated request when it is unchanged), but with `Connection: close` after a retry.
- Retryable: connection dropped, timeout, interrupted read, HTTP 408/429/5xx, and an
  HTTP 200 reply that is empty or unparseable. Fatal: any other non-200 status, response
  too large, destination not allowed, TLS unsupported.
- Failover: dropping/5xx prefers moving to the next endpoint immediately; a timeout retries
  the same endpoint once if it had already succeeded, then moves. A failed endpoint is
  deprioritized for 120 000 ms. `retcode != 0` on the small-object path is **fatal**
  (no CDN-level retry); on the multiphase path it is a *server* error, retried up to 8
  times with a total wait budget of 900 s, immediate for the codes
  `-5103179, -5103202, -5103205, -5103211, -5103215, -5103216, -5103217` and otherwise
  backing off `0,1,1,1,3,3,3,6` s (or `retrysec` when 0 ≤ retrysec < 900), each retry on
  the next endpoint with a new `seq`.

---

## 6. Limits, timeouts, gating

| constant | value | where enforced |
|---|---|---|
| `MAX_MESSAGE_BYTES` | 16 777 216 | one business packet, and short-link response |
| `MAX_CDN_BODY` | 2 097 152 | every CDN request and reply |
| `MAX_CDN_TRANSFER_BYTES` | 26 214 400 (25 MiB) | ordinary file plaintext/ciphertext ceiling |
| `MAX_NATIVE_UPLOAD_BYTES` | 26 214 383 (25 MiB − 17) | image original, video, `/uploadv3` File ceiling |
| `MAX_LARGE_FILE_BYTES` (`MAX_RESERVED_FILE_BYTES`) | 536 870 912 (512 MiB) | reserved/large file, download ceiling |
| `MAX_VIDEO_SOURCE_BYTES` | 536 870 912 | outgoing video source and readback |
| `MAX_SMALL_VIDEO_REPLY_BYTES` | 52 428 800 (50 MiB) | unadvertised small-video reply bound |
| `MAX_VOICE_CDN_BYTES` | 16 777 216 | CDN voice download |
| `UPLOAD_CHUNK` | 65 536 | `/uploadv3` chunk |
| `STORAGE_UPLOAD_CHUNK` | 131 072 | `/uploadstorage` chunk |
| `VOICE_UPLOAD_CHUNK_BYTES` | 32 768 | `uploadvoice` range |
| `MAX_RECORD_PLAINTEXT` | 65 519 | one MMTLS record |
| thumbnail dimensions | ≤ 320 × 320, JPEG | image/video thumbnails |
| standard/thumbnail JPEG | ≤ 65 520 bytes, ≤ 4096 px edge | `jpeg_dimensions` |
| image original | ≤ 25 MiB − 17, ≤ 8192 px reported | `original_jpeg_dimensions` |
| `NativeOptions.timeout` | default 30 s, ≤ 120 s | short-link exchange and MMTLS |
| CDN client timeout | caller-supplied, ≤ 120 s | every CDN request |
| MMTLS short-link reuse | `min(ticket.lifetime − 60 s, 3600 s)` | ticket cache |
| HTTP connect timeout / pool idle | 10 s / 15 s, 8 idle conns per host | HTTP transport |

The 25 MiB − 17 figure is deliberate: 26 214 383 + a full padding block = 26 214 384, i.e.
strictly under `MAX_CDN_TRANSFER_BYTES`. `file_send_request` flips field 6 to `7` at
exactly `plaintext_bytes > 26 214 400`.

Version gating: `DeviceProfile.client_version` must be exactly **-227271398** (Linux
4.1.13.26); `device_id` exactly 16 bytes; the packet `cert_version` is fixed at 39. There
is no per-CGI version gate. **[ambiguous]** the "32 MiB plaintext ceiling" often quoted for
this client does not exist as a constant here — the ceilings are 25 MiB and 512 MiB; the
only 32 in the slice is the 32 KiB voice range.

---

## 7. SILK voice-note encoder contract

- PCM in: mono, 16 000 Hz, signed 16-bit little-endian samples; ≤ 960 000 samples.
- Codec profile: SILK, internal rate 16 000, packet size 320 samples, **bit rate 40 000**,
  complexity 2, no in-band FEC, no DTX. 20 ms packets.
- Output framing (must be byte-exact): byte 0 = `0x02`, bytes 1..10 = `#!SILK_V3`, then for
  each 20 ms frame a 2-byte **little-endian** length prefix followed by the SILK payload.
  (The reference validates `encoded[0] == 2` and `encoded[1..10] == "#!SILK_V3"` on upload;
  the decoder also tolerates a bare `#!SILK_V3` at offset 0.)
- Pre-gain: peak-normalize to ≤ 28 000 (`gain = 28000 * 32768 / peak` when peak > 28000),
  applied as `sample * gain >> 15`.
- Bounds: `MAX_NOTE_MS = 60 000`; `MAX_NOTE_BYTES = 10 + 3000 * (2 + 150) = 456 010`;
  `MAX_STREAM_BYTES = 512 768` output buffer; decode accepts up to 300 000 ms and packet
  length ≤ 5120, `0x0000` = DTX frame, negative length = end of stream.

---

## 8. End-to-end step order (per media kind)

Common: 1) prepare material (random 16-byte `aes_key`, 32-hex `file_key`, AES-128-ECB
ciphertext with PKCS#7, md5/sha256 of plaintext); 2) `getcdndns` (CGI 379) once and cache;
3) upload to the CDN over plain HTTP/443 (§5.4 or §5.5); 4) submit the message over the
short-link exchange.

- **image**: upload original (chunked) with `thumbdata`+`midimgdata` inline in chunk 1 →
  `uploadmsgimg` (CGI 110) → read reply field 10 as `MsgId`.
- **video**: validate MP4 `ftyp` at bytes 4..8 → upload video (chunked) with the thumbnail
  inline in chunk 1 → `uploadvideo` (CGI 149) with `playlength = play_seconds`; if an
  unmodified original is also offered, upload it separately (type 4, optional `task_id`,
  `/uploadv3` under 25 MiB else multiphase) and add fields 48..51.
- **voice**: encode SILK (§7) → submit 32 KiB ranges through `uploadvoice` (CGI 127) until
  the end flag, carrying the server message id forward in field 6 → field 12 of the final
  reply is the `MsgId`.
- **file**: compute plaintext md5/size; if `> 25 MiB` call `sendfileuploadmsg` (CGI 6691)
  to obtain `file_upload_token` + `overwrite_newmsgid`; upload the object (`/uploadv3` if
  `File` and ≤ 25 MiB − 17 and ciphertext < 25 MiB, else multiphase with `filetype` 5 or 7);
  `sendappmsg` (CGI 222) with the §4.4 XML and outer field 5 = md5, field 6 = 7 when
  `> 25 MiB`.

No step is automatically retried after a suspected submission except CDN requests (§5.7).

---

## 9. Ambiguities and disagreements (read before trusting §2)

1. **CGI numbering disagrees with the installed client.** `cgi-mapping_-229367541.xml`
   assigns `uploadmsgimg → reqid 9 / respid 1000000009`, `uploadvideo → 39`,
   `uploadvoice → 19`, `sendappmsg → 107`; the reference uses `110`, `149`, `127`, `222`.
   Neither file contains `sendfileuploadmsg` or `getcdndns` at all. Note that ids that
   *do* agree (`sendmsg 2`, `uploadhdheadimg 46`, `autoauth 254`, `checkloginqrcode 233`)
   and the `respid = 1000000000 + reqid` scheme suggest one namespace, so the mismatch is
   real rather than a formatting artefact. Entry `149` in the file is `talknoop` and `127`
   is `shaketranimgreport`. **Reading:** the reference's numbers are the legacy
   `/cgi-bin/micromsg-bin/*` cgi ids written into the business packet varint; the file's
   `reqid` is a command id for the newer `netproto=2` pipe. A reimplementation must use the
   reference's numbers as given in §2; if the server rejects them, try the file's reqids.
2. **Link classification disagrees.** The file marks `uploadmsgimg`/`uploadvideo` short
   (`nettype=1`) but `uploadvoice`/`sendappmsg` long (`nettype=3`). The reference carries
   all four over the short-link HTTP exchange (handshake to `long_host` on :80, POST to
   `short_host` on :80 — §1.1). No long-link business write exists in this slice.
3. **`<img>` / `<videomsg>` / `<voicemsg>` spellings are local reconstructions**, and the
   `uploadmsgimg`/`uploadvideo`/`uploadvoice` requests carry no XML at all.
4. **Image/video request field *names* are inferred**; only the numbers, types and order
   are literal. Two quirks are worth calling out because a real client may key on them:
   field 23 is the thumbnail *height* and field 24 the *width* (video: 21 height, 22 width);
   and image field 17/19 vs field 25 pair the main key/lengths with the thumbnail.
5. **Video original `task_id`** is a caller-supplied non-zero u64 required only by
   `upload_video_original_*`; its source (a server `taskid`) is not derivable from this
   slice. The multiphase `apply/uploadblock/fin/complete` all send `taskid` too.
6. **`ocr`/`_xwechat_1` client-id suffix** is only a test convention.
7. **`local*` XML wrappers** put the element inside `<msg>`; the appmsg body for files is
   itself the `<appmsg>` element and is *not* wrapped before being embedded in field 6.
8. **`getcdndns` request has only field 1**, so the "CDN host list" is entirely
   server-driven; endpoints are cached from the reply and are IPv4 literals on port 443
   with plaintext HTTP, i.e. no SNI and no certificate check on that carrier.
9. **Outer field 11 = 2 / field 9 = 10 = 0 on `sendappmsg`** are unlabelled constants; keep
   them literal.

## 10. Verification vectors

`fixtures/synthetic-media-wire.json` holds independently-derived hex for the exact request
shapes of this slice, using `uin = 123`, `device_id = 01*16`, `client_version = -227271398`,
`device_type = "UnifiedPCLinux synthetic x86_64"`, `own_username = "synthetic-user"`,
`destination = "filehelper"`, `created_at = 1234567`, `client_id = "synthetic_client_id_0001"`,
`aes_key = 01*16`, `md5 = "0"*32`, sizes 30 bytes, and a 16-byte SILK body
`[2] ++ "#!SILK_V3" ++ [0]*6` with `duration_ms = 4000`. Keys: `fileHex`, `imageHex`,
`videoHex`, `voiceHex`. Match these byte-for-byte before anything else.
