# WeChat 4.x native (`micromsg` + MMTLS) — session / login / sync / contact slice


> **On the numbers below.** They are the reference implementation's table. The
> installed client ships its own, which disagrees on every call it lists, and routing
> is by path - so neither is wrong and both work. Read
> [../CGI-NUMBERS.md](../CGI-NUMBERS.md) before "fixing" one of these to match, and
> `scripts/cgi-table.ps1` will print the client's table beside ours.
Byte-exact reimplementation spec. Field numbers are normative. Anything marked
**FLAG** is ambiguous, unverified against the installed client, or version-gated.

## 0. Provenance

Reference implementation (all paths relative to
`C:\tools\recon\crates\wechat-protocol-4.4.0\`):

| Area | File(s) |
| --- | --- |
| Login state machine, `LoginAttempt`, `AccountState`, `reduce_auth`, `redirect` | `src/client.rs` |
| Frame packing, `AuthenticatedPacket`, `Prelogin`/HybridECDH, `account_keys` | `src/business.rs` |
| Typed wire messages (QR/poll/manual auth/sync/AddMsg/contact/room/send/heartbeat) | `src/wire.rs` |
| Numbered protobuf codec, `buffer`/`unbuffer`, `base_code`, `rewrite_fields` | `src/protobuf.rs` |
| `notice_id` derivations | `src/notice.rs` |
| Contacts bootstrap + CGI 8674 reliable contact stream | `src/contact_sync.rs`, `src/contact_fields.rs`, `src/wire.rs`, `src/account_operations.rs` |
| `syncsimplechatroomdata` group catalog | `src/group_inventory.rs` |
| CGI 8674/15031 scenes | `src/openim_sync.rs` |
| `AccountState` persistence, lifecycle, exchange/admission | `src/account.rs`, `src/account_scope`-in-`src/account.rs`, `src/account_scoped.rs` |
| Long-link transport, notification decoding, keepalive | `src/push.rs` |
| MMTLS records/handshake/short HTTP exchange/`pack_longlink` | `src/mmtls.rs` |
| Service codes / session rejection | `src/errors.rs` |
| LAN risk challenge | `src/lan_login.rs`, `fixtures/lan-login.json`, `fixtures/lan-login.md` |
| Crypto primitives (CBC, AES-GCM envelopes, P-224/P-256 ECDH, RSA-1024 PEM) | `src/crypto/mod.rs`, `src/crypto/pure_rust_backend.rs` |

Ground truth from the installed Windows WeChat 4.2.1.11:

* `C:\Users\Administrator\AppData\Roaming\Tencent\xwechat\net\host\cgi-mapping_-229367541.xml`
  (newest of 13; SHA-256 `FF660A23BD96F5B6CA57140A3AB742379ABF4BE61DD8F35A06B4976F35F1AD91`).
  519 `<cgi>` entries total: **85 in `<cgilist prefix="/cgi-bin/micromsg-bin/">` with a
  `reqid`**, 42 more in that prefix without one (card/`a2auth` group), the rest under
  `/cgi-bin/mmbiz-bin/`, `/cgi-bin/mmpay-bin/**`.
* Response ids in that file are exactly `respid = 1000000000 + reqid`; the long-link
  reply-command offset in `src/push.rs` (`REPLY_OFFSET = 1_000_000_000`) is the same
  convention, which corroborates the long-link framing below.
* All `nettype="3" netstrategy="0" netproto="2" netchannel="1"`.

### 0.1 CGI id disagreement table (**the single most important finding**)

The reference crate targets the **Linux 4.1.13.26 native profile**, whose cgi id table is a
*legacy* numbering. The installed Windows 4.2.1.11 uses a *different* numbering for the same
function names. There is **no single arithmetic offset** between the two tables; the mapping
must be table-driven.

| Function (path tail) | crate id (Linux profile) | crate varint bytes | Windows XML `reqid` | Status |
| --- | --- | --- | --- | --- |
| `getloginqrcode` | **502** | `F6 03` | **232** | DIFFER |
| `checkloginqrcode` | **503** | `F7 03` | **233** | DIFFER |
| `pushloginurl` | **654** | `8E 05` | **247** | DIFFER |
| `secmanualauth` | **252** (used for complete-login) | `FC 01` | **433** | DIFFER |
| `manualauth` | (not used by crate) | — | **253** | crate unused |
| `newauth` | (not used) | — | **178** | crate unused |
| `autoauth` | (not used) | — | **254** | crate unused |
| `secautoauth` | **763** (renewal) | `FB 05` | **434** | DIFFER |
| `newsync` | **138** | `8A 01` | **121** | DIFFER |
| `heartbeat` | **518** | `86 04` | **238** | DIFFER |
| `newsendmsg` | **522** | `8A 04` | **237** | DIFFER |
| `sendappmsg` | **222** | `DE 01` | **107** | DIFFER |
| `uploadmsgimg` | **110** | `6E` | **9** | DIFFER |
| `uploadvoice` | **127** | `7F` | **19** | DIFFER |
| `uploadvideo` | **149** | `95 01` | **39** | DIFFER |
| `searchcontact` | **106** | `6A` | **34** | DIFFER |
| `verifyuser` | **137** | `89 01` | **44** | DIFFER |
| `sendemoji` | **175** | `AF 01` | **68** | DIFFER |
| `geta8key` | **233** (`channels::PAGE_CGI`) | `E9 01` | **155** | DIFFER |
| `tenpay` | **385** | `81 03` | **185** | DIFFER |
| `newinit` | absent (crate bootstraps with `initcontact`) | — | **27** | see §4 |
| `oplog` | **681** | `A9 05` | **absent** | crate-only |
| `logout` | **282** | `9A 02` | absent | crate-only |
| `getcdndns` | **379** | `FB 02` | absent | crate-only |
| `statusnotify` | **251** | `FB 01` | absent | crate-only |
| `revokemsg` | **594** | `D2 04` | absent | crate-only |
| `getcontact` | **182** | `B6 01` | absent | crate-only |
| `initcontact` | **851** | `D3 06` | absent | crate-only |
| `contactsync` | **8674** | `E2 43` | absent | crate-only |
| `getchatroommemberdetail` | **551** | `A7 04` | absent | crate-only |
| `getchatroominfodetail` | **223** | `DF 01` | absent | crate-only |
| `batchgetheadimg` | **123** | `7B` | absent | crate-only |
| `downloadvoice` | **128** | `80 01` | absent | crate-only |
| `downloadappattach` | **221** | `DD 01` | absent | crate-only |
| `getqrcode` | **168** | `A8 01` | absent | crate-only |
| `syncsimplechatroomdata` | **15595** | `EB 79` | absent | crate-only |
| `extdeviceuploadlaninfo` | **22312** | `A8 AE 01` | absent | crate-only |
| `sendfileuploadmsg` | **6691** | `A3 34` | absent | crate-only |
| `batchmodcontacttype` | **3990** | `96 1F` | absent | crate-only |
| `openimsync` / `openimcontactsync` | **810** / **15031** | `AA 06` / `B7 75` | absent | crate-only |
| `sendpat` | **849** | `D1 06` | absent | crate-only |

**FLAG (decision needed).** Picking one table is a hard fork: the legacy ids ride the
`key_version` 10014/50005 business profile and the crate's short-link paths, while
`longlink` commands already use the *new* ids (see §8). Do not mix: a request whose business
header carries `cgi=138` must go to `/cgi-bin/micromsg-bin/newsync`, and its long-link
envelope command, if used, is `121`.

---

## 1. Login state machine, end to end

`LoginStatus`: `Pending, Scanned, Approved, Expired, Cancelled, Rejected, Completed`.

Timing: `expires_at = now + 240`; **hard deadline `created_at + 900`**. A `Pending` QR dies at
`min(expires_at, hard)`; `Scanned`/`Approved` or a QR-less saved-device attempt die only at the
hard deadline. `local_time > deadline` ⇒ `Expired` with no request sent. `Completed`,
`Cancelled`, `Rejected` are terminal; a poll after those is an error.

Every prelogin step goes through one helper
(`prelogin_rpc_async_options`), whose *fixed order* matters:

1. `AsyncSession::connect(long_host)` — full MMTLS handshake on the **long** host; take
   `session.short` (resumption ticket + access PSK) and `session.certificate_region`; close the
   long socket.
2. `business::profile_for_region(region)` → key version **10014** for region `1`, **50005** for
   region `2` (pinned P-256 point + ECDSA PEM from `fixtures/business-public-keys.json`).
   When `fixed_version` is supplied it overrides the region (10014 unless 50005).
3. `Prelogin::prepare(plain, profile, auth_key)`; `business::prelogin_packet(...)` with
   `compression=2`, `encryption=12`, `checksum=0`, `key_version=<10014|50005>`,
   `cert_version=0`, `client_version=0`, `uin=0`.
4. `mmtls::short_exchange_async(short, short_host, path, packet, …)` → HTTP POST to the
   **short** host.
5. `business::split(reply)`; `return_code == 0` (`Service::NativeEnvelope`) **and**
   `envelope.cgi == cgi` **and** `envelope.encryption == 12`, else hard error.
6. `prepared.decrypt_reply(&envelope.payload)` → plaintext. Returned cookie is adopted.

### 1.1 `getloginqrcode` — CGI 502, `POST /cgi-bin/micromsg-bin/getloginqrcode`

`wire::qr_request(device, computer_name)`:

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(device, uin=0, task=0)` (nested, see §1.1.1) |
| 2 | bytes | `buffer(random::<16>())` = `SKBuiltinBuffer{1:len, 2:data}` |
| 3 | varint | `0` |
| 4 | bytes | `computer_name`, non-empty, ≤255, no NUL |

#### 1.1.1 `BaseRequest` (`wire::base_request`) — reused by nearly every authenticated call

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | single byte `0x00` |
| 2 | varint | `uin` |
| 3 | bytes | `device_id` — must be exactly **16** bytes; generated as `("l" + hex(16 random bytes))[..16]` |
| 4 | int32 | `client_version` — **must equal `-227271398`** (`0xF2741D1A`) |
| 5 | bytes | `device_type`, non-empty, ≤1024, no NUL |
| 6 | varint | `task` (0 for prelogin/QR/poll; 1 for manual auth; 12 for autoauth) |

`DeviceProfile::validate` additionally requires `device_type` ≤1024 and no NUL.

Response `wire::decode_qr`:

| # | Type | Meaning |
| --- | --- | --- |
| 1 | bytes | `BaseResponse{1:Ret}`; `Ret` must be `0` (`Service::QrLogin`) |
| 2 | bytes | `SKBuiltinBuffer` → **QR PNG bytes** |
| 3 | bytes | `identifier`, non-empty, ≤4096 |
| 4 | varint | scalar, read but unvalidated (**FLAG**: purpose unknown) |
| 5 | bytes | `SKBuiltinBuffer` → `notify_key`, non-empty, ≤1024 |

PNG must be ≥33 bytes, start `89 50 4E 47 0D 0A 1A 0A`, have `IHDR` at offset 12; width/height
are **big-endian u32 at offsets 16 / 20**, each within `21..=4096`.

### 1.2 `checkloginqrcode` — CGI 503, `POST /cgi-bin/micromsg-bin/checkloginqrcode`

Carries the attempt cookie and `fixed_version = attempt.key_version`.

Request `wire::poll_request_at(device, identifier, now_ms)`:

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(device, 0, 0)` |
| 2 | bytes | `buffer(random::<16>())` |
| 3 | bytes | `identifier` |
| 4 | varint | `(now_ms & 0xFFFF_FFFF) / 1000` — truncated seconds |
| 5 | varint | `0` |

Response `wire::decode_poll(input, notify_key)`:

| # | Type | Meaning |
| --- | --- | --- |
| 1 | bytes | `BaseResponse{1:Ret}`; `Ret==0` (`Service::LoginPoll`) |
| 3 | bytes *optional* | package. **Absent ⇒ `status=None`, nothing else**. Present ⇒ nested: `{1: SKBuiltinBuffer ciphertext, 2: varint}` |

`plain = AES-128-CBC-open(ciphertext, key=iv=notify_key zero-padded to 16, PKCS#7)`, then decode
`LoginQRCodeNotifyData`:

| # | Type | Meaning |
| --- | --- | --- |
| 2 | varint | **status** (required) |
| 3 | bytes *opt* | `credential3` |
| 4 | bytes *opt* | `credential4` |
| 17 | bytes *opt* | `SKBuffer` wrapping `LoginQRCodeNonStoreExtNotifyData`; inner **field 1 varint == 11 ⇒ `lan_challenge = true`** |

Status mapping and gates (exhaustive):

| status | no `lan_challenge` | with `lan_challenge` |
| --- | --- | --- |
| 0 | keep `Scanned` if already `Scanned`, else `Pending` | → `Scanned`, credentials dropped |
| 1 | `Scanned` | → `Scanned`, credentials dropped |
| 2 | `Approved`, must carry `credential3`+`credential4` both non-empty ≤65536 | → `Scanned`, credentials dropped |
| other | `Rejected` (unknown terminal never counts as approval) | → `Scanned` |

`Approved`/`Rejected` stop the LAN listener. Retryable poll failures only: transport
`Timeout|Disconnected|Interrupted`, io `TimedOut|WouldBlock|ConnectionReset|ConnectionAborted|
ConnectionRefused|UnexpectedEof|BrokenPipe|NotConnected`, HTTP `408|429|500|502|503|504`,
messages `"MMTLS deadline exceeded"`, `"MMTLS connection closed"`. Everything else is terminal.

### 1.3 LAN risk challenge — CGI **22312**, `POST /cgi-bin/micromsg-bin/extdeviceuploadlaninfo`

Triggered only by `lan_challenge` with status `0..=2`; sent **once per attempt**
(`lan_upload_attempted` is set *before* submit). Bind `0.0.0.0:8050..=8100` (first free),
non-blocking, enumerate local IPv4 addresses.

Request (`lan_login::request`):

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(device, 0, 0)` |
| 2 | bytes | message of repeated `{1: bytes(IPv4 text), 2: varint(port)}` entries (≤64 addresses) |
| 3 | bytes | `identifier` |
| 4 | bytes | `buffer(random::<16>())` |

Response: `1 = BaseResponse{1:Ret}` (`Ret` must be 0), `2 = token` (non-empty, ≤4096, valid UTF-8).

Listener reply to a connecting phone: **big-endian `u32` total length including itself**, then
JSON `{"scene":"xwechat","token":"<token>"}`. Status strings `waiting_for_phone` / `token_sent` /
`stopped`. Failure reasons: `cancelled_or_expired`, `interface_enumeration_failed`,
`no_ipv4_address`, `listener_unavailable`, `ports_unavailable`, `invalid_token`, `already_armed`,
`upload_failed`, `upload_rejected_or_invalid`, `upload_already_attempted`, `listener_stopped`,
`unsupported_transport`. A LAN challenge is **not** approval.

Fixture (`fixtures/lan-login.json`, synthetic):
`requestHex = 0a3c0a010010001a1030313233343536373839616263646566209abad093ffffffffff012a16556e696669656450434c696e75782066697874757265300012130a110a0c3139322e3136382e312e323310f23e1a0c73796e7468657469632d7172221408101210000102030405060708090a0b0c0d0e0f`,
`responseHex = 0a020800120f73796e7468657469632d746f6b656e`,
`frameHex = 000000317b227363656e65223a2278776563686174222c22746f6b656e223a2273796e7468657469632d746f6b656e227d`,
`notifyHex = 10018a010608021202080b`.

### 1.4 Saved-device login — CGI **654**, `POST /cgi-bin/micromsg-bin/pushloginurl`

No QR. Requires a previous `AccountState`: `device`, `own_username`, `auto_auth_key` (non-empty),
`cookie` (≤15), `key_info` (≤1MiB).

**RSA-1024 client key**: `crypto::generate_rsa_1024_public_pem()` → SPKI public key, PEM, LF line
endings. It appears **only here**, embedded as request **field 10** inside an `SKBuiltinBuffer`.
It is *not* in `secmanualauth`.

`wire::push_login(profile, username, token, public_key)`:

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(profile, 0, 0)` |
| 2 | bytes | `username` (≤128) |
| 4 | bytes | 32 random bytes |
| 5 | bytes | `buffer(random::<16>())` |
| 6 | varint | `3` |
| 8 | bytes | `buffer(auto_auth_key)` |
| 10 | bytes | `buffer(public_key_pem)` |
| 12 | varint | `1` |
| 13 | bytes | `"en"` |
| 14 | varint | `0` |
| 15 | varint | `0` |

`wire::decode_push`: `1 = BaseResponse{1:Ret}` (`Ret==0`, `Service::SavedDeviceLogin`);
`2 = identifier` **exactly 20 bytes**; `3 = SKBuffer notify_key` **exactly 16 bytes**.
Attempt gets `qr_png = []`, `width = height = 0`, 240s/900s deadlines. Then poll (§1.2) and
complete (§1.5) exactly as with a QR.

### 1.5 Complete login — CGI **252**, `POST /cgi-bin/micromsg-bin/secmanualauth`

`manualauth` (253) and `newauth` (178) exist in the client table but are **not** used; the crate
uses `secmanualauth`, and `secautoauth` (763) for renewal. Requires `status == Approved`.

Order of operations:

1. `attempt.validate_at(now)`; stop the LAN listener.
2. `inner = Ecdh::generate_for(Curve::P224)`; `point = inner.public()` = **57 bytes**,
   `0x04 || X(28) || Y(28)`.
3. `request = wire::manual_auth(device, computer_name, credential3, credential4, point, key_info)`.
4. POST with `cookie = attempt.cookie`, `key_version = None` (region-derived).
5. Decode; `code = BaseResponse.Ret`. If `code == -301` **and first attempt**: follow redirect,
   replace hosts + cookie, retry **once**. Else `ServiceRejected::check(Service::AccountAuthentication, code)`.
6. `reduce_auth(&reply, None, &inner, &device, &next_cookie)` → `AccountState`; set
   `long_host`/`short_host`; `validate()`; `status = Completed`; zeroize `credential3/4`.

`wire::manual_auth` layout (outer `{1: bytes(rsa), 2: bytes(aes)}`):

| Outer # | nested | # | Type | Value |
| --- | --- | --- | --- | --- |
| 1 (`rsa`) | | 1 | bytes | `buffer(random::<16>())` |
| | | 2 | bytes | `message{1: int32 713, 2: bytes buffer(point)}` |
| | | 3 | bytes | `credential3` |
| | | 4 | bytes | `credential4` |
| | | 5 | bytes | empty |
| 2 (`aes`) | | 1 | bytes | `base_request(profile, uin=0, **task=1**)` |
| | | 2 | bytes | auth body (below) |
| | | 5 | varint | `0` |
| | | 8 | bytes | `computer_name` (≤255) |
| | | 9 | bytes | `device_type` |
| | | 11 | bytes | empty |
| | | 13 | int32 | `1000` |
| | | 19 | bytes | `"0"` |
| | | 22 | varint | `2` |
| | `auth` body | 2 | bytes | `wt = {1: bytes(empty), 4: bytes buffer([0x00])}` |
| | | 5 | bytes | `buffer(key_info)` — **only when `key_info` is non-empty** |

Multiple independent encoders confirmed `aes.1.6 == 1` for *both* the QR and saved-device
approval paths.

**Redirect (code `-301`)**: reply `5 = network`; `network.1 = hosts` (message);
`hosts.2` repeated `{1: source host bytes, 2: destination host bytes}`; map
`"long.weixin.qq.com"` and `"short.weixin.qq.com"`; ambiguity is an error; destination must pass
`mmtls::validate_host`. One redirect only.

#### 1.5.1 `reduce_auth` — credential recovery

Top level:

| # | Type | Meaning |
| --- | --- | --- |
| 1 | bytes | `BaseResponse{1:Ret}`; must be `0` |
| 2 | varint | `update_mask`. Bits `1 → 3`, `2 → 4`, `4 → 5` each **require** the section present |
| 3 | bytes | `AuthSect` — raw-retained in `auth_snapshot.auth`, and the credential source when bit 0 set |
| 4 | bytes | `AccountSect` — raw-retained; inner field 1 = `own_username` (must equal any previous) |
| 5 | bytes | `NetworkSect` — raw-retained; redirect map |
| 6 | bytes | `ax_auth` — raw-retained (present in the code's unit fixture) |

Credentials are read **only if `update_mask & 1`**; otherwise a previous state is mandatory.

Inside `AuthSect` (field 3):

| # | Type | Recovered into |
| --- | --- | --- |
| 1 | varint | `uin` — non-zero, must equal previous |
| 2 | bytes | ECDH message for `account_keys` |
| 3 | bytes | `SKBuiltinBuffer` ciphertext → `session_key` source |
| 4 | bytes | `SKBuiltinBuffer` → `auto_auth_key` |
| 9 | bytes | `SKBuiltinBuffer` → `database_password` (must be empty or **32** bytes) |
| 10 | bytes | `SKBuiltinBuffer` → `key_info` |
| 19 | varint | flags; **bit 2 (0x4) ⇒ field 3 is CBC ciphertext** |
| 23 | bytes | `SKBuiltinBuffer` → `request_key` (expect 24) |
| 24 | bytes | `SKBuiltinBuffer` → `response_key` (expect 24) |

`business::account_keys(inner, auth)` exactly:

```
flags  = auth[19] or 0                       // non-varint -> error
raw    = unbuffer(auth[3])                   // SKBuiltinBuffer{1:len,2:data}, len must match
if flags & 4:
    e     = decode(auth[2]); e[1] must be 713
    pt    = unbuffer(e[2]); pt.len == 57 && pt[0] == 4
    sec   = inner.derive(pt)                 // P-224 x-coordinate, 28 bytes
    key   = md5(sec)                         // 16 bytes
    session = aes_128_cbc_decrypt(key=iv=key, raw)   // PKCS#7
else:
    session = raw
session must be non-empty and <= 65536
request_key  = unbuffer(auth[23]) or empty
response_key = unbuffer(auth[24]) or empty
```

`cookie`: adopted from the reply envelope if non-empty; `≤15` bytes.

`wire::auto_auth` (renewal via CGI **763** `secautoauth`, `Service::AutomaticAuthentication`,
same `-301` redirect): parses `auto_auth_key` as `{1: buffer(32-byte part1), 2: non-empty}`;
`rsa = {2: bytes buffer(part1), 3: bytes message{1: int32 713, 2: bytes buffer(point)}}`;
`aes = {1: bytes base_request(device, uin, task=12), 2: bytes auth_body, 3: bytes buffer(auto_auth_key),
6: 0, 9: computer_name, 10: device_type, 11: "en", 12: empty, 19: device_type}` where `auth_body`
is `{2: wt{4: buffer([0])}}` plus optional `{5: buffer(key_info)}`.

### 1.5.2 HybridECDH prelogin envelope (every prelogin / credential CGI)

`business::Prelogin` wraps **all** of `getloginqrcode`, `checkloginqrcode`,
`extdeviceuploadlaninfo`, `pushloginurl`, `secmanualauth`, `secautoauth`. It is an outer
P-256 ECDH envelope sealed into business request fields; the actual `BaseRequest` payload rides
inside it as field 5.

`prepare(plain, profile, auth_key)`, in order:

1. `local = Ecdh::generate_for(P256)`; `point = local.public()` = **65 bytes**, `0x04||X||Y`.
2. `prefix = b"1415" || point`; `aad = sha256(prefix)`.
3. `shared = sha256(local.derive(profile.point))` — profile point must be 65 bytes, `0x04`.
4. `random32 = 32 random bytes`.
5. `encrypted_random = envelope_seal(random32, shared[..24], aad, random_iv12)`.
6. `auth_block = auth_key.is_empty() ? [] : envelope_seal(random32, auth_key[..24], aad, random_iv12)`
   (`auth_key` must be ≥24 bytes when non-empty).
7. `extracted = hmac(b"security hdkf expand", random32)`; `derived = expand(extracted, aad, 56)`
   (HKDF-Expand/SHA-256).
8. `payload_aad = sha256(prefix || encrypted_random || auth_block)`.
9. `encrypted_payload = envelope_seal(plain, derived[..24], payload_aad, random_iv12)`.

Request fields:

| # | Type | Value |
| --- | --- | --- |
| 1 | varint | `1` |
| 2 | bytes | `message{1: varint 415, 2: bytes point}` |
| 3 | bytes | `encrypted_random` |
| 4 | bytes | `auth_block` (empty bytes when no auth key) |
| 5 | bytes | `encrypted_payload` |

`decrypt_reply(reply)`:

| # | Type | Check |
| --- | --- | --- |
| 1 | bytes | `message{1: varint curve, 2: bytes point}`; `curve` **must be 415**, point 65 bytes `0x04` |
| 2 | varint | `credential ∈ {1,2}`; `credential == 2` requires the request to have carried an auth key |
| 3 | bytes | ciphertext |
| 4 | bytes | ECDSA-SHA256 DER signature over `sha256(encrypted_payload || ciphertext)` against the profile's pinned P-256 SPKI PEM — **verified only when `credential == 1`** |

`shared = sha256(local.derive(server_point))`;
`aad = sha256(derived[24..] || plain_request || b"415" || server_point || decimal(credential))`;
`plain = envelope_open(ciphertext, shared[..24], aad)`.

`envelope_seal(plain, key24, aad, iv12) = AES-192-GCM(deflate(plain)) || iv || tag` — the
plaintext is always zlib-deflated first; `envelope_open` inverts it from the trailing
28-byte `iv||tag` slice.

**FLAG.** The crate calls this helper with `auth_key = &[]` for every login/renewal step, so the
`credential == 2` branch and field 4 are never exercised end to end. A port must still emit field
4 (empty) to match the byte layout.

### 1.6 Verified QR refresh

`refresh_qr_login_async` is legal only for `Expired` **and** `qr_png` non-empty; re-issues
`getloginqrcode` with the same device and installation `key_info`.

### 1.7 `newinit` — **FLAG, crate has no such call**

The crate never sends `newinit`. Contact bootstrap = **`initcontact` (851)** paging +
**`contactsync` (8674)** + **`getcontact` (182)** (§4). The installed client's table has
`newinit = reqid 27` and *no* `initcontact`/`contactsync`/`getcontact`. Treat
`initcontact 851` as the Linux-profile name of the same bootstrap role; a re-implementation must
decide per table and may need `newinit 27` with an unknown request layout.

---

## 2. Authenticated request framing

`business::pack(policy, encrypted)` — byte-exact:

```
byte 0      = 0xBF
bytes 1..3  = flags: u16 LE = ((length as u16) << 2)
                            | (compression as u16)
                            | ((cookie.len() as u16) << 8)
                            | ((encryption as u16) << 12)
tail        = client_version(BE u32) || uin(BE u32) || cookie
              || varint(cgi) || varint(original_length) || varint(pre_encryption_length)
              || varint(key_version) || varint(cert_version) || varint(checksum)
              || 0xFF || varint(notice_id) || 0x00 0x00 || varint(0)
              || sequence(BE u16)
length      = tail.len() + 3          // must be <= 63
out         = [0xBF, flags_le_u16, tail, encrypted]
```

Constraints: `cookie.len() <= 15`, `compression <= 3`, `encryption <= 15`, both lengths
≤ `MAX_MESSAGE_BYTES`.

Reader `business::split` mirrors it: `base = if input[0]==0xBF {1} else {0}`;
`header = (flags >> 2) & 63`; `cookie_len = (flags >> 8) & 15`; **`cookie_offset = base + 10`**;
`return_code = BE i32 at base+2..base+6`; then varints `cgi`, `original_length`,
`pre_encryption_length`, two skipped varints; when `base == 0` the varint cursor must land exactly
on `header`. `compression = flags & 3`, `encryption = flags >> 12`.
Consequence: in a *request* the `return_code` slot holds `client_version` and the following 4
bytes hold `uin`, so offsets `base+2..` and `cookie_offset = base+10` line up only with the
`0xBF`-prefixed, 4+4-byte layout above. **FLAG**: the response is assumed to write `Ret` into the
`client_version` slot; both are read through the same helper, so a re-implementation must keep
the field order identical.

### 2.1 `AuthenticatedPacket::prepare` — encryption mode selection

| mode | when | body | key used to seal | key used to open reply | `compression` |
| --- | --- | --- | --- | --- | --- |
| **5** | `request_key` **or** `response_key` empty | zlib-deflate(plain), used only if shorter than plain | `session_key` (16) | `session_key` | `1` if compressed, else `2` |
| **13** | both `request_key` and `response_key` non-empty (24/24 enforced) | plain, no compression attempt | `request_key` (AES-192-GCM envelope, AAD `b""`) | `response_key` | `2` |

Mode 5 encryption = AES-128-CBC with `normalized_cbc_key` (key truncated/zero-padded to 16 and
used as **both key and IV**), PKCS#7. Mode 13 encryption = `envelope_seal(body, request_key, b"",
iv12)` = `AES-192-GCM(deflate(body)) || iv || tag`.

Policy fields: `client_version = device.client_version as u32`, `uin`, `cookie`,
`original_length = plain.len()`, `pre_encryption_length = body.len()`, `key_version = 0`,
`cert_version = **39**`, `checksum = checksum(uin, plain)`, `encryption = mode`,
`notice_id = notice::notice_id(&encrypted)`, `sequence = random u16 BE`.

Reply `decode_verified_transport_reply`: `split`; `return_code == 0` (`Service::NativeEnvelope`);
`envelope.cgi == cgi`; `envelope.encryption == mode`; `envelope.compression ∈ {1,2}`;
body = mode 13 ? `envelope_open(payload, key, b"")` : CBC-open(payload, key);
`body.len() == pre_encryption_length`; plain = `compression==1 ? inflate(body) : body`;
`plain.len() == original_length`. Cookie from the envelope is adopted into `AccountState`.

### 2.2 `checksum`

```
input  = BE u32(payload.len()) || md5(BE u32(uin))
prefix = md5(input)
a = 1; b = 0
for byte in prefix || payload:  a = (a+byte) % 65521;  b = (b+a) % 65521
return (b << 16) | a
```

Independent vectors: `(0, [], 0x4E970913)`, `(1, "a", 0x39D20759)`,
`(0x12345678, "abc", 0x69430A30)`, `(u32::MAX, 0..=255, 0xF74E868E)`.

### 2.3 `notice_id` (`notice.rs`)

`notice_id(bytes) = from_md5_hex(lowercase_hex(md5(bytes)))`. Input domain is exactly 32 chars of
`[0-9a-f]`. The transform is a flattened, 900-slot, wrapping-`u64` straight-line program
(`from_md5_hex`), ending in `& 0xFFFF_FFFF`. Pre-login packets hash the `Prelogin` request bytes;
authenticated packets hash the **encrypted** payload.

Vectors: md5-hex `"0"*32 → 1661168143`, `"f"*32 → 1667433512`,
`"0123456789abcdef0123456789abcdef" → 1663058469`; `notice_id(b"") → 1661159480`,
`(b"a") → 1665223448`, `(b"abc") → 1668286726`,
`(b"synthetic notice checksum") → 1662085121`.

### 2.4 Short-link transport and cookie/sequence rules

`mmtls::short_exchange_async`: HTTP `POST http://{short_host}/mmtls/{8 lowercase hex of 4 random
bytes}`, headers `Content-Type: application/octet-stream`, `User-Agent: MicroMessenger Client`,
`Upgrade: mmtls`, `Accept: */*`, `Cache-Control: no-cache`, `Connection: close`.

The short session is cached per host (`ShortLinkCache`); a transport error invalidates it and the
next call performs a new handshake. Verified replies adopt a non-empty cookie (≤15) into the
state. Business `sequence` is a fresh random `u16` per packet.
`mmtls::validate_host`: non-empty, ≤253, ASCII, per-label 1..63 with `[a-z0-9-]` and no leading or
trailing `-`, and the name must end `.wechat.com` or `.weixin.qq.com`.
`ServiceRejected::SESSION_REJECTED == -13` means "credentials no longer accepted" for
`NativeEnvelope|Heartbeat|Sync|Contact|ContactSync|AppAttachment|SavedDeviceLogin|
AccountAuthentication|AutomaticAuthentication`; it does **not** apply to `CdnBootstrap`, `Voice`,
`LoginPoll`.

---

## 3. NewSync

| aspect | short link | long link |
| --- | --- | --- |
| call | `NativeClient::sync(cursor)` → `sync_scene(cursor, 6)` | `AsyncPushConnection::sync(cursor, scene)` |
| business cgi | **138** | **138** |
| long-link envelope command | — | **121** |
| path | `POST /cgi-bin/micromsg-bin/newsync` | same packet inside a long-link frame |
| scene allowlist | `{6, 7}` | `{1, 6, 7}` |

Request `wire::sync_request(cursor, device_type, scene)`; caller substitutes `[0x00]` when the
cursor is empty:

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `message{1: varint 0}` — a serialized `SyncKey` with `KeyCount = 0` |
| 2 | varint | `Selector = 7` |
| 3 | bytes | `buffer(cursor)` — the persisted `SyncKey` blob |
| 4 | varint | `scene` |
| 5 | bytes | `device_type` (≤1024, non-empty) |
| 9 | varint | `0` |

Response `wire::decode_sync(input, prior)`:

| # | Type | Meaning |
| --- | --- | --- |
| 1 | varint→i32 | `code`. `-2006` = server reset ⇒ adopt incoming cursor wholesale and skip `ServiceRejected`; otherwise must be `0` (`Service::Sync`) |
| 2 | bytes | `CmdList{1: varint count, 2: repeated CmdItem}`; `count` must equal the decoded command count |
| 3 | varint | `flags` (`ContinueFlag`) |
| 4 | bytes | `SKBuiltinBuffer` → new `SyncKey` cursor; validated by `decode_cursor` |

`CmdItem = {1: varint id (i32), 2: SKBuiltinBuffer payload}` — note the payload is **buffered**
here, unlike the contact stream (§4.3).

Cursor commit (`apply_cursor(prior, incoming, code)`): `code == -2006` ⇒ replace; `incoming`
empty ⇒ keep prior; `prior` empty ⇒ use incoming; else merge by key id with **unsigned max** and
re-encode `SyncKey{1: count, 2: repeated {1: key u32, 2: value u32}}`.
`decode_cursor` = `{1: KeyCount, 2: repeated {1: Key u32, 2: Val u32}}`
(known-answer: `08 01 12 04 08 16 10 07` → `[(22, 7)]`).
`continuation = (flags & 7) != 0 && incoming != (prior or [0x00])`.

### 3.1 `AddMessage` (command id **5**), `wire::decode_add_message`

| # | Type | Meaning |
| --- | --- | --- |
| 1 | varint | `numbered1` (i32) |
| 2 | bytes | `SKString{1: FromUserName}` — non-empty ≤512 |
| 3 | bytes | `SKString{1: ToUserName}` — non-empty ≤512 |
| 4 | varint | **`Type`** (i32) |
| 5 | bytes | `SKString{1: Content}`; `content_text` when valid UTF-8 |
| 6 | varint | required, semantics unlabelled (`numbered6`) |
| 7 | varint | required, semantics unlabelled (`numbered7`) |
| 8 | bytes | required present; `SKBuiltinBuffer` → `inline_data` |
| 9 | varint | `CreateTime` (u32, seconds) |
| 10 | bytes *opt* | `MsgSource` |
| 11 | bytes *opt* | opaque |
| 12 | varint *opt* | `NewMsgId`; `0` ⇒ `None`; stringified otherwise |
| 13 | varint *opt* | `server_sequence` when present (correlated to official `server_seq`; **never fabricate 0**) |

`peer`: `Type == 10000` ⇒ `FromUserName`; else `FromUserName == own_username` ⇒ `ToUserName`;
else `FromUserName`. `sender_id = None` for group peers (`@chatroom`, `@im.chatroom`).
`outgoing = FromUserName == own_username`. Hard check: `From == own || To == own || peer is a
group id`, else the message is rejected.

### 3.2 Message `Type` values that matter

| Type | Handling |
| --- | --- |
| 1 | text — also the `Type` the crate sends for text |
| 3, 34 | accepted quoted-reference types (`quote_send` allowlist `1,3,34,42,43,47,48,49`) |
| 37, 65 | friend-verify messages (`contact_requests`) |
| 42, 66, 67 | contact card (send + `contact_card::parse_contact_card`; 67 ⇒ `@kefu.openim`, 66 ⇒ `@openim`) |
| 43 | video |
| 47 | emoji |
| 48 | static location |
| 49 (subtype 19) | app message / merge-forward history over CGI 222 |
| **51** | `statusnotify` read control — see §3.3 |
| 10000 | system/group notice; **`peer` is forced to `from`** |
| 10002 | system message (`calls/system_message.rs`) |

### 3.3 Deriving a "chat/session list with unread/last message"

There is no session-list CGI in this slice; the caller folds sync output itself:

1. Run NewSync until `continuation == false`, committing the returned cursor **only after**
   successful decode (adopting on `-2006`, merging otherwise).
2. For each command id `5`, decode with §3.1. Group by `peer`. Keep the newest record per peer by
   `(created_at, server_sequence, server_message_id)`; `created_at` (`f9`) is the last-message
   time and `content` (`f5`) the last-message body.
3. Unread / read-through state comes only from `Type 51` controls
   (`read_control.rs`): content must be XML `<msg><op id="OP"><username>PEER</username>
   <name>lastMessage</name><arg>{"messageSvrId":"<u64>","MsgCreateTime":"<u64>"}</arg></op></msg>`.
   Strict shape: exactly one `<op>`, 3 element children, `username == message.to`,
   `name == "lastMessage"`, no namespaces, no mixed text, `message.from == own`, `message.to != own`,
   `peer == to`, `outgoing`, `created_at != 0`, both `arg` JSON numbers canonical non-zero u64.
   `thread = message.to`; **`through_time = AddMsg field 9`** (the notification time), *not* the
   JSON `MsgCreateTime`.
   Opcodes: `1` = lastMessage (full), `2` = entry read (skip `fmessage`), `5` = exit read with an
   unread-clear side effect. Opcodes `2`/`5` are **not** aliases for `1`.
4. Contact rows for the peers come from §4; group rows additionally from §5.

Other sync streams and their command ids: contact stream `2 = ModContact`, `4 = DelContact`
(§4.3); favorites `200`, `229`; WeCom `400/402/403/404` (CGI 810 / 15031).

---

## 4. Contacts

### 4.1 Bootstrap loop (`initcontact`) — CGI **851**, `POST /cgi-bin/micromsg-bin/initcontact`

Request `wire::init_contacts_request(own_username, contact_sequence, room_sequence)`:

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `own_username` (≤256, non-empty) |
| 2 | varint | `contact_sequence` |
| 3 | varint | `room_sequence` |

Response `wire::decode_init_contacts`: `1 = BaseResponse{1:Ret}` (`Ret==0`,
`Service::ContactBootstrap`); `2 = contact_sequence` (optional, default 0); `3 = room_sequence`
(optional, default 0); `4 = more` (non-zero); `5` repeated usernames (≤512, no control/whitespace,
unique, ≤10000).

**Termination rule** (`account_operations::init_contacts`): if `more`, the returned
`(contact_sequence, room_sequence)` pair must differ from the pair just sent — otherwise
`"Contact bootstrap made no cursor progress"`. Loop while `more`, then hydrate the collected
usernames with `getcontact` in batches of ≤2.

### 4.2 `getcontact` — CGI **182**, `POST /cgi-bin/micromsg-bin/getcontact`

Request `wire::contact_request` (batch is **1 or 2** identities):

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(device, uin, 0)` |
| 2 | varint | `usernames.len()` |
| 3 | repeated bytes | each = `SKString{1: username}` (`≤256`) |
| 4 | varint | `0` |
| 6 | varint | `0` |

No duplicates (duplicate ⇒ error). Response `wire::decode_contacts(input, requested)`:
`1 = BaseResponse{1:Ret}` (`Service::Contact`); `2 = declared count` must equal the number of
`field 3` slots **and** be `<= requested.len()`; `3` repeated `ModContact` blobs; `4` = per-slot
result codes, either unpacked varints or one packed bytes blob, each decoded as a signed i32 and
required to be exactly `requested.len()` entries when present.

Unavailable-slot rule: a slot whose `field 1` is **explicitly present and empty** with
`results[index] == 1` in a fully aligned response is an omitted-`ModContact` placeholder and is
skipped; the surviving contacts must still align index-for-index with `requested`.

`ContactRecord` (`wire::decode_contact_record`) — `ModContact` field numbers:

| # | Type | Field |
| --- | --- | --- |
| 1 | bytes | `SKString{1: UserName}` — required, non-empty |
| 2 | bytes | `SKString{1: NickName}` |
| 10 | bytes | `SKString{1: Remark}` |
| 30 | bytes | `Alias` (raw UTF-8 string, not SKString) |
| 39 | bytes | large head image URL (raw string) |
| 40 | bytes | small head image URL (raw string) |

Full-snapshot fields required by the star/block writer (`contact_marks`): fields **1..=14 all
present**, field **7 = `0xFFFFFFFF`** (`BitMask`, "flags sent whole"), field **8 = `BitVal`**
(`bit 0x1` = saved ordinary contact, `0x40` = starred, `0x08` = blocked), field **89** =
`FieldUpdateCtrlInfo` controls, saved verbatim in `extra_buffer` **field 43**.
`contact_fields::contact_field_controls` reads field 89 as `{1: count, 2: repeated entry}` with
entry `{1: group_id u32, 2: version u64, 3: u32 (ignored), 4: repeated {1: field number}}`;
missing field 89 ⇒ `None` (clears saved controls); counts are **not** checked (≤256 caps only).
**FLAG**: the crate's `ContactRecord` does not surface `flag`/`verify`/`type`; a re-implementation
that needs them must read field 8 (and the field-89 gate) directly.

### 4.3 Contact stream (`contactsync`) — CGI **8674**, `POST /cgi-bin/micromsg-bin/contactsync`

Its **own** `rs_config`/`sync_11` cursor; the message `SyncKey` is request context only.

Request (`contact_sync::sync_request`):

| # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `base_request(device, uin, 0)` |
| 2 | varint | scene: `Login 7`, `Notified 3`, `AutoAuth 1`, `Continuation 4` |
| 3 | varint (repeated, sent unpacked, one element) | `notify` — push notify sequence for `Notified`, `0` at login, the first page's value on continuations |
| 4 | bytes | `sync_11` cursor = `SyncKeyBuffer{repeated 1: {1: key u32, 2: value u64}}` |
| 5 | bytes | message `SyncKey` (context only) |

Response `contact_sync::decode`: `1 = BaseResponse{1:Ret}` (`Service::ContactSync`);
`2` repeated u64 continue flags (≤64); `3` = new cursor (validated); `4` repeated
`{1: id i32, 2: raw protobuf payload}` — **`field 2` is raw bytes, not an SKBuffer** (opposite of
NewSync). Continue while any flag is non-zero, with scene 4.
Cursor validation: ≤65536 bytes, every field 1 must be a message whose field 1 is a unique u32 key
(≤256 keys) and field 2 a u64.
Known-answer wire tails after the base request (Notified/`0x4000004`, Login/`0`, Continuation):
`1003188480802022060a04080b10072a016b`, `1007180022060a04080b10072a016b`,
`1004188480802022060a04080b10072a016b` for cursor `{1:{1:11, 2:7}}` and message cursor `b"k"`.

### 4.4 Group catalog — CGI **15595**, `POST /cgi-bin/micromsg-bin/syncsimplechatroomdata`

Request: `1 = base_request`, `2 = raw cursor`. Response: `1 = Ret` (`Service::GroupMetadata`),
`2` repeated `ModContact`, `3 = next_cursor`, `4 = control{1: more, 2: wait_seconds}`.
`more` requires a non-empty cursor; `!more || next_cursor != sent_cursor` is enforced by the caller.

---

## 5. Room / group

Request — CGI **551**, `POST /cgi-bin/micromsg-bin/getchatroommemberdetail`:
`1 = base_request(device, uin, 0)`, `2 = room_id` (≤256, must end `@chatroom`),
`3 = varint version` (pass the cached version, `0` to force).

Response `wire::decode_room(input, room_id)`:

| # | Type | Meaning |
| --- | --- | --- |
| 1 | bytes | `BaseResponse{1:Ret}` (`Service::Room`) |
| 2 | bytes *opt* | echoed room id; must equal the requested one |
| 3 | varint | `version` |
| 4 | bytes | `ChatRoomMemberData` |
| 5 | bytes *opt* | `owner`, kept when non-empty |
| 6 | varint *opt* | full-member count; must equal the number of `field 7` entries |
| 7 | repeated bytes | `SKString{1: name}` full member ids (≤256, no control/whitespace, unique, <10000) |
| 8 | varint *opt* | administrator control — **non-zero means "replace the administrator list"**, not a count |
| 9 | repeated bytes | `SKString{1: name}` administrators; empty names are sentinels and are skipped |

`ChatRoomMemberData`: `1 = count` must equal the member count; `2 = repeated member`:
`1 = UserName` (required, unique), `2 = NickName` (opt), `3 = room display name` (opt),
`6 = flags u32` (**required**), `7 = opaque bytes` (opt).
Members are a **delta** list — the count is independent of the `field 6`/`field 7` full identity
list. Hand-built 551 fixture: `0a 02 08 00 18 07 22 02 08 00`.

Group display name: the room's own name is the `ModContact` nickname (field 2) of the
`@chatroom` username, obtained via `getcontact` (or from the sync stream); per-member names inside
the room come from member field 3. The crate does **not** resolve a group name from 551.
Related: CGI **223** `getchatroominfodetail` (`group_detail_request`: `1 = base`, `2 = group`) —
replies `2 = announcement`, `3 = version`, `4 = editor`, `5 = published_at`, `6 = status`,
`12 = xml`; omission of 2/12 means empty, unlike a sparse `ModContact` patch.

---

## 6. `send_text` receipt — CGI **522**, `POST /cgi-bin/micromsg-bin/newsendmsg`

Request `wire::typed_send_request_with_source(destination, content, 1, created_at, client_id,
source)` — outer `{1: varint 1 (count), 2: bytes(item)}`:

| item # | Type | Value |
| --- | --- | --- |
| 1 | bytes | `SKString{1: destination}` (≤256) |
| 2 | bytes | `content` (≤64 KiB, non-empty) |
| 3 | varint | `msg_type` = **1** for text (42/66/67 for cards, 48 for location) |
| 4 | varint | `created_at` (must be > 0) |
| 5 | varint | `client_id` (must be > 0) — `ClientMsgId` |
| 6 | bytes *opt* | `MsgSource` (≤256 KiB) — **omitted entirely** when `None`/empty |

`client_message_id` (`wire::client_message_id`) is SuperFastHash over the **persisted task
client-ID string bytes** (not the content), with `len` as the seed and sign-extended `int8`
semantics for the 1/2/3 tail bytes. Vectors: `b"" → 0`, `b"a" → 291415938`,
`b"abc" → 3535673738`, `b"native_test_0123456789" → 483784200`, `[0xFF] → 0`,
`[1,2,0xFF] → 2571803832`, `0..=255 → 3840866583`.

Response `wire::decode_text_send(input, destination, client_id)`:
`1 = BaseResponse{1:Ret}`; if `Ret != 0` ⇒ `accepted = false`, `outer_code = Ret`, stop.
Otherwise `2 = declared count` must be `1` and exactly one `field 3` must exist;
`3 = item`: `1 = Ret (i32)`, `2 = SKString{1: destination}`, fields `3..=7` must be present
varints, `4 = echoed ClientMsgId` (must equal `client_id`), `8 = server message id` (non-zero when
`item.Ret == 0`).
Acceptance: `accepted = (item.Ret == 0)`; correlation flags
`returned_destination_matches = (item.2.1 == destination)` and
`returned_client_id_matches = (item.4 == client_id)`. Report success only when all three agree;
`client_message_id` is a *scheduling* hash, not a server idempotency guarantee.

Known-answer encoding: `text_send_request_with_source("r","x",1,2,Some("<msgsource/>"))` =
`0801121c0a030a0172120178180120012802320c3c6d7367736f757263652f3e`.

---

## 7. Persistence

`AccountState` (`schema == 1`) — all of it must be saved and reused:

| Field | Constraint | Why |
| --- | --- | --- |
| `device.device_id` | 16 bytes | identity in every `BaseRequest` |
| `device.device_type` | non-empty ≤1024, no NUL | required by `BaseRequest` and sync `field 5` |
| `device.client_version` | `-227271398` | framing slot |
| `uin` | nonzero | `BaseRequest` f2, checksum, logout |
| `own_username` | non-empty ≤256 | peer/orientation, `initcontact` f1, read-control checks |
| `cookie` | ≤15, mutable | business header; adopted from every verified reply |
| `session_key` | **16** | mode-5 CBC key |
| `request_key` / `response_key` | both empty, or both **24** | mode-13 selection + AES-192-GCM |
| `auto_auth_key` | ≤1 MiB | `secautoauth` renewal and `pushloginurl` trust token |
| `key_info` | ≤1 MiB | installation identity; replayed in manual auth f5 / autoauth |
| `database_password` | empty or 32 | official profile password (AuthSect f9 `SKBuffer`), never in an HTTP response |
| `auth_snapshot{update_mask, response, auth, account, network, ax_auth}` | each ≤1 MiB | audit/update gate; the mask's bits 1/2/4 gate which sections armed a credential change |
| `long_host` / `short_host` | hosts valid per §2.4 | defaults `long.weixin.qq.com` / `short.weixin.qq.com` |

`key_info` buys you: a stable installation identity across `getloginqrcode` retries
(`refresh_qr_login_async`), and it is echoed in both `secmanualauth` (`aes.2.5`) and
`secautoauth` (`aes.2.5`). `auto_auth_key` buys you: saved-device login without a QR
(`pushloginurl` f8, plus `require_saved_device` token shape `{1: buffer(32), 2: non-empty}`) and
single-shot session renewal via `secautoauth` (CGI 763) with the same `-301` redirect handling.

Saved-device re-login path: `pushloginurl` (§1.4) with `device`, `own_username`, `auto_auth_key`,
`key_info`, current `cookie` → `identifier` (20) + `notify_key` (16) → poll `checkloginqrcode`
(no QR image) → require status `2`/`Approved` → `secmanualauth` with the *same* `key_info`.
Explicitly **not** permitted: reusing the old `session_key`/`request_key`/`response_key`
before `secmanualauth` accepts.

Baseline JSON import (`AccountState::from_baseline_json`) field names — useful for a Rust port's
file format: `schema`=1, `deviceId` (canonical base64), `deviceType`, `clientVersion`, `uin`
(number or string), `ownUsername`|`username`, `cookie`, `sessionKey`, `field23` → `request_key`,
`field24` → `response_key`, `autoAuthKey`, `keyInfo`, `databasePassword`, `authSections` (mask),
`authResponse`, `authSect`, `accountSect`, `networkSect`, `axAuthSect`, `longHost`, `shortHost`.
Base64 must be canonical. An `accountSect.1` username, when present, must equal `ownUsername`.

Ownership rules worth copying: credentials are versioned by a generation counter; a renewal
(`secautoauth`) that accepts *identical* keys still invalidates existing long-link connections.
`NativeRequestNotSubmitted` distinguishes "cancelled before submit" from an uncertain post-submit
outcome; after submission nothing is retried automatically.

---

## 8. Heartbeat and connection

| aspect | short link | long link |
| --- | --- | --- |
| call | `NativeClient::heartbeat(cursor)` | `AsyncPushConnection::heartbeat(cursor)` |
| business cgi | **518** | **518** |
| long-link envelope command | — | **238** |
| path | `POST /cgi-bin/micromsg-bin/heartbeat` | frame payload = the same business packet |

Request `heartbeat_request_at(state, cursor, unix_secs)`:
`1 = bytes(base_request(device, uin, 0))`, `2 = varint(unix_time_secs)`,
`3 = bytes(buffer(cursor))` — the cursor is the current `SyncKey`, so a heartbeat doubles as a
sync-hint carrier.
Response `decode_heartbeat`: `1 = BaseResponse{1:Ret}` (`Service::Heartbeat`),
`2 = next_interval (u32)`, `3 = selector (u32)`.
**FLAG**: the returned `next_interval`/`selector` are decoded but nothing in this slice consumes
them; a re-implementation must decide whether to honour a shorter interval or a selector-triggered
sync.

### 8.1 Long-link framing (`mmtls::pack_longlink` / `unpack_longlink`)

```
BE u32   total length = 16 + payload.len()      // payload <= 65503
BE u16   0x0010
BE u16   0x0001
BE u32   command
BE u32   sequence
         payload
```

`unpack_longlink` re-checks `len`, `0x10`, `1`. The streaming decoder requires
`16 <= n <= MAX+16`, checks `pending[4..8] == [0,16,0,1]`, and treats a short buffer as
"need more".

Long-link RPC (`push::AsyncConnection::rpc`): `keepalive()` first; `sequence = next_sequence()`
(starts at 1, increments, must not reach `0xFFFFFFFF`); build the business packet with
`AuthenticatedPacket::prepare`; send with `send_application(command, sequence, packet)`;
then poll up to 64 frames: a frame whose `sequence` differs is queued as a notification; the
matching frame must have `command == request.command + 1_000_000_000`, else error.
Cookie from the reply is adopted.

Application records are MMTLS kind **`0x17`** sealed with AES-GCM; handshake records are `0x16`
and the close/alert `0x15`/`0x19`. Keepalive = NOOP command **6** with sequence `0xFFFFFFFF` and
empty payload, sent when `now - last_keepalive >= 30s` and no NOOP is outstanding; a NOOP
outstanding for `15s` is a hard timeout. The reply is command `6 + 1_000_000_000`, i.e. **the
`respid` convention of the client's own cgi table**. `AsyncSession::connect(long_host)` yields
`session.short` (the resumption ticket + access PSK) used by every short-link call, plus the
certificate region/version.

Notification decoding (`push::notifications`): command **24** with sequence 0 is *not* a notice;
its 4-byte payload is a **big-endian selector**. Bit `0x1|0x2|0x4` ⇒ message sync; bit `0x100` ⇒
Moments sync; bit `0x200000` with no message bits and no others ⇒ `openimsync` (810). Command
**192** ⇒ favorites. Command **356** with sequence 0 = `ReliableNotify`: field 2 must equal
action `11`, field 3 = `ReliableNotifyCommBizData` whose field 1 is a biz bitmask; **bit 11 ⇒
contactsync 8674** and **bit 12 ⇒ openimcontactsync 15031**, each with the notify sequence from
field 2's `ReliableSyncNotifyData.field1` (0 when absent). Unknown commands are retained as
transport traffic.

---

## 9. Ambiguities to resolve before porting

1. **Two cgi tables** (§0.1). No arithmetic relation. `newinit 27` has no crate-side layout.
2. `decode_qr` field **4** is read and discarded.
3. `AddMessage` fields **6** and **7** are required but semantically unlabelled.
4. `decode_sync` reads `Ret` from response field 1 while `split` reads the envelope's
   `return_code` from the `client_version` slot; the exact server-side placement of `Ret` in a
   *business* response header is inferred, not captured.
5. `heartbeat` `next_interval`/`selector` are decoded and ignored.
6. `RoomRoster` field 8 is a replacement *control*, not a count (multiple encoders pin this).
7. `Admin(9)` empty-string sentinels are skipped, not preserved.
8. Contact `flag`/`verify`/`type` are not surfaced by `ContactRecord`; read field 8 (and the
   field-89 gate) directly if needed.
9. `account_keys` only handles `flags & 4`; the non-encrypted branch trusts `AuthSect.f3` raw.
10. Group display name is never resolved by a CGI in this slice.

---

## 10. Summary — critical numbers

Numbers are decimal; cgi varints are in §0.1.

* **`client_version` = `-227271398` (`0xF2741D1A`)**, `device_id` = 16 bytes, `device_type` free.
* Business header: `0xBF`, `u16 LE flags = ((len)<<2)|compression|(cookielen<<8)|(enc<<12)`,
  tail `client_version(BE u32) || uin(BE u32) || cookie || varint cgi || varint orig_len ||
  varint pre_enc_len || varint key_version || varint cert_version || varint checksum || 0xFF ||
  varint notice_id || 00 00 || varint 0 || sequence(BE u16)`.
* Modes: **13** (both 24-byte keys present; AES-192-GCM, `cert_version=39`, `compression=2`) else
  **5** (`session_key`, zlib only if shorter, AES-128-CBC key=iv). Prelogin uses `encryption=12`,
  `compression=2`, `key_version∈{10014,50005}`, `checksum=0`, `client_version=0`, `uin=0`.
* `checksum` = Adler32 over `md5( BEu32(len) || md5(BEu32(uin)) )` and payload.
* `notice_id` = `from_md5_hex(hex(md5(payload)))`.
* Login: `getloginqrcode` cgi **502**; `checkloginqrcode` **503**; `secmanualauth` **252**;
  `pushloginurl` **654**; `secautoauth` **763**; LAN upload **22312** (ports 8050–8100).
  Windows table: 232 / 233 / 433 / 247 / 434 / — .
* `secmanualauth` carries a **P-224** 57-byte point in `rsa.2.2` (`{713, buffer(point)}`) and
  `key_info` in `aes.2.5`; `aes.1.6 = 1` (task). Reply `AuthSect` f1=uin, f2=ECDH, f3=CBC session,
  f4=auto_auth_key, f9=db password(32), f10=key_info, f19 flags(bit 0x4 ⇒ f3 encrypted),
  f23=request_key, f24=response_key; `session_key = CBC-open(f3, md5(P224_secret))`.
* Sync: cgi **138** short / long-link command **121**; req f2 `Selector=7`, f3 `buffer(SyncKey)`,
  f4 scene (6/7 short, 1/6/7 long), f5 device type, f9 0; rsp f1 code (`-2006` reset), f2 CmdList,
  f3 ContinueFlag, f4 new KeyBuf; `continuation = flags&7 && cursor moved`.
* `AddMsg` = command **5**: f2 from, f3 to, f4 Type, f5 content, f9 create time, f12 NewMsgId,
  f13 server_sequence; peer rule from f4==10000 / own-username compare.
* Contacts: `initcontact` cgi **851** (f5 page usernames, loop while f4 `more`, cursors must
  advance), `getcontact` cgi **182** (batch ≤2), `contactsync` cgi **8674** (scenes 7/3/1/4, own
  `sync_11` cursor, f4 payload raw not buffered), catalog **15595**.
* Room: cgi **551**, req `{base, room_id, version}`, rsp f4 members (member f1 user, f3 room name,
  f6 flags), f5 owner, f6/f7 full ids, f8 control, f9 admins.
* Send: cgi **522**, item f1 dest, f2 content, f3 Type=1, f4 time, f5 ClientMsgId, f6 MsgSource;
  rsp `item.1 == 0` and `item.4 == client_id` and `item.2.1 == dest` confirm acceptance;
  `item.8` = server message id. `client_message_id` = SuperFastHash of the task client-ID string.
* Heartbeat: cgi **518**, long-link command **238**, req `{base, unix_secs, buffer(SyncKey)}`;
  NOOP long-link command **6** seq `0xFFFFFFFF` per 30 s; reply command offset `+1_000_000_000`.

### Exact call order

```
1  AsyncSession::connect("long.weixin.qq.com")            -> session.short, region
2  profile_for_region(region)                             -> key_version 10014|50005
3  qr_request(device, computer_name); prelogin_packet     -> POST getloginqrcode (502)
4  decode_qr -> qr_png(f2), identifier(f3), notify_key(f5); expires_at = now+240, hard +900
5  loop: poll_request_at(identifier); POST checkloginqrcode (503) w/ cookie, fixed key_version
6        decode_poll -> CBC-open(f3.1, notify_key) -> notify.f2 status
7        status 0/1 -> keep polling; 2 -> credentials f3/f4
8        if notify.f17.1 == 11 -> POST extdeviceuploadlaninfo (22312); bind 8050..8100;
                                 reply JSON {"scene":"xwechat","token":f2}; keep polling once
9  inner = Ecdh::P224; manual_auth(device, computer_name, c3, c4, inner.public(), key_info)
10 POST secmanualauth (252) w/ cookie                          [code -301 -> redirect, retry 1x]
11 reduce_auth -> uin, own_username, session_key, request_key, response_key,
                  auto_auth_key, key_info, database_password, cookie, hosts
12 AccountState::validate(); persist
---- authenticated session: mode 13 if request_key+response_key else mode 5 ----
13 initcontact (851) paging while f4 more (cursors must advance) -> usernames
14 getcontact (182) batches of <=2 -> ContactRecord rows
15 contactsync (8674) scene 7 at login, scene 3 on push, scene 4 while continue flags
16 newsync (138) scene 6 (long link: command 121, scene 1/6/7); decode_sync -> commit cursor
17 decode_add_message on command 5; group by peer; read_control on Type 51 -> unread/last
18 getchatroommemberdetail (551) for each @chatroom
19 heartbeat (518; long link command 238) with the committed SyncKey
20 send_text: newsendmsg (522) Type 1, ClientMsgId = client_message_id(task_id)
   accept only if item.1 == 0 && item.4 == client_id && item.2.1 == destination
```
