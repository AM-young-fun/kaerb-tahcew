# Analysis: how the installed WeChat client actually talks, and what its login
# state is

Everything here was read off this machine and off the wire. It is the evidence
base for the protocol numbers hard-coded in `crates/wxproto`. Dates: 2026-12-10.

## 1. The target that was analysed

| fact | value |
| --- | --- |
| client | Weixin `4.2.1.11` (`F:\programs\Weixin\Weixin.exe`, `Weixin.dll` 196 MiB) |
| data root | `%APPDATA%\Tencent\xwechat` |
| accounts with saved login dirs | `test_account_a`, `wxid_test_contact` |
| leftover 3.x data | `Documents\WeChat Files\{test_account_a, test_account_b}` |
| network | a TUN proxy is up (remote peers show as `198.18.x.x`, fake-IP range) |

### Dead end: the five localhost listeners

`Weixin.exe` listens on `127.0.0.1:{14013,14016,14019,14022,14023}`. All five
close the connection on a plain `GET /` and never answer `GET /json/version`, so
none of them is a usable local HTTP/CDP API — the "just call the running client"
route does not exist for 4.2.1.11. That is why this repo speaks the protocol
instead.

## 2. What the client's own configuration says

`%APPDATA%\Tencent\xwechat\net\` is a compact protocol description:

* `host\ip.ini` — the authoritative host list: long link
  `long.weixin.qq.com` / `sglong.wechat.com`, short link
  `short.weixin.qq.com` / `sgshort.wechat.com`, `port=443;80;8080`.
* `host\cgi-mapping_*.xml` (68 KB, 519 `<cgi>` entries) — function name to
  numeric id, with `respid = 1000000000 + reqid` and
  `nettype` 1 = short link, 3 = long link.
* `host\host-redirect.xml` — the IDC map (`long.weixin.qq.com` →
  `sglong.wechat.com`, …).
* `host\nextprotocol.ini`, `mmstn_config.ini` — protocol selection per network.
* `net\psk.key`, `net\config.ini` — transport keys and framing settings.

### Live confirmation of the carrier

`Get-NetTCPConnection` on the running client shows exactly one long-lived
external socket:

```text
Weixin.exe (PID 26672) -> 101.32.133.53:80   Established
```

Port **80**, not 443, and not TLS: the payload is MMTLS (a bespoke record
protocol at version `0xf104`), which is why a naïve TLS proxy cannot read it.
`101.32.133.53` is a `long.weixin.qq.com` address.

## 3. The CGI number fork — the single biggest trap here

There are **two unrelated numbering tables for the same function names**, and no
arithmetic relation between them:

* the **legacy** ids the 4.x Linux profile still puts in the *mm header*
  (`getloginqrcode` 502, `checkloginqrcode` 503, `secmanualauth` 252,
  `newsync` 138, `heartbeat` 518, `newsendmsg` 522, `uploadvoice` 127, …);
* the **4.2.1.11** ids in this machine's `cgi-mapping`, which are the
  **long-link envelope commands** (`getloginqrcode` 232, `newsync` 121,
  `heartbeat` 238, `newsendmsg` 237, `uploadvoice` 19, …).

Both are real. Long-link frames use the second table as the outer command while
the inner header still uses the first, which is exactly what the reference
implementation does (`newsync` = header cgi 138 **and** command 121;
`heartbeat` = 518 **and** 238). This repo sends everything over the short link,
where only the header cgi matters, so it ships the legacy table.

Two more traps in the same file:

* `newinit` (27) is present, but the 4.x client does **not** use it — contact
  bootstrap is `initcontact` + `contactsync` + `getcontact`, and those names are
  **absent** from the file entirely, so their ids cannot be read off it.
* Whole function families (`pay`, `newyear`, `snsv2_*`, …) reuse reqids that
  collide with `basic` ids; a lookup by name alone is ambiguous.

## 4. What "login state" is

The native login state is not a cookie jar. It is:

| item | where it comes from | why it matters |
| --- | --- | --- |
| `device_id` (16 bytes), `device_type`, `client_version` | client-side, random per install | the server binds the session to it |
| QR `identifier` + `notify_key` | `getloginqrcode` (502) | the challenge; `notify_key` decrypts the poll notification |
| `cookie` (≤ 15 bytes) | every reply envelope | must be echoed back |
| `uin`, `own_username` | `secmanualauth` (252) | account identity |
| `session_key` (16 B) | CBC-unwrapped from AuthSect field 3 with `md5(P-224 ECDH secret)` | mode-5 request key |
| `request_key` / `response_key` (24 B each) | AuthSect fields 23/24 | mode-13 keys, if the account has them |
| `key_info`, `auto_auth_key` | AuthSect fields 10 / 4 | let a later run renew instead of re-scanning |

The official client persists its own version of this in
`%APPDATA%\Tencent\xwechat\login\<alias>\key_info.dat`: 180 bytes, a `0a a8 01`
wrapper around a 168-byte body whose last ~150 bytes are opaque, and whose first
16 bytes are a stable per-install header. It is **not** directly reusable —
the client's internal key derivation is not exposed — so this repo logs in once
and keeps its own `state/account.json`.

## 5. What was verified live, and how

`cargo run -p wxproto --example prelogin_probe` performs one real challenge and
prints every step, which is how the two bugs below were found:

1. **MMTLS transcript.** The handshake transcript must be built from record
   *bodies*. Framing the ClientHello first produced a wrong `traffic()` seed and
   the server's signature record failed to authenticate. Fixed in
   `mmtls::LongLink::connect`.
2. **Short-link address walking.** `short.weixin.qq.com` resolves to several
   addresses that are not equally reachable through the local TUN proxy;
   `TcpStream::connect` gives up on the first. `connect_host` now walks them.

After both fixes, one run reports, in order: `ServerHello` parsed
(`key_id=5 region=1 version=5`), handshake keys derived, signature record opened
and the ECDSA signature **verified against the pinned key**, two tickets issued,
server Finished verified, NOOP proved, short link exchanged, envelope parsed as
`ret=0 cgi=502 enc=12`, and the business envelope decrypted to a 2564-byte zlib
payload — i.e. a genuine QR challenge.

The console output of `wxapi` then decoded to
`http://weixin.qq.com/x/4ZflUEcncmcUswAAAAAA`, and `GET /api/qr` serves the same
3735-byte PNG.

## 6. Risk handling

The account is shared with the running client, so:

* requesting a QR challenge is harmless and was done repeatedly;
* the handshake is cached ~50 minutes instead of being redone per call;
* the background sync is one page every 8 s (20 s after a failure);
* nothing is auto-resent once a send has been submitted;
* a fresh native login can displace another desktop login, which is why the
  first scan is treated as the one deliberate, account-affecting step.

## 7. Open questions

* Whether the server also accepts the legacy ids on the *long*-link envelope
  commands (the reference does it this way; this repo avoids long-link requests
  entirely).
* The four reserved bytes between the return code and the cookie in a response
  header are parsed but not interpreted.
* `cgi-mapping` lists `port=443;80;8080`, but only 80 was observed in use.
