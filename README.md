# kaerb-tahcew — WeChat 4.x native protocol client + HTTP API, in Rust

`kaerb-tahcew` talks to WeChat the way the official desktop client talks to it.
No injected DLL, no Windows API, no UI automation, no Electron helper, no
OpenSSL, no official binary shipped alongside: just a Rust process that speaks
the wire protocol, so it runs on Linux.

## Finish it in three steps

The binary is built and running; the only missing piece is a phone.

```powershell
scripts\run.ps1                 # build if needed, then print the QR and wait
# scan the QR from .wxapi\login-qr.png, or open http://127.0.0.1:8765/api/qr
# tap confirm on the phone - the console then does the rest by itself
```

The phone will list the login as a new device. `--device-name` and `--device-type`
choose what it says, so it can read like your own machine rather than a random one:

```powershell
scripts\run.ps1 -DeviceName "MY-PC" -DeviceType "Windows 10"
```

(Windows-gnu only: that script forwards them; on Linux pass them to `wxapi`
directly. The name and type are baked into the first login, so set them before
scanning.)

After the scan the process runs a read-only self check and then sends exactly four
messages to 张三 (text, image, video, voice), printing a receipt for each and
finally confirming the conversation carries them. Nothing else is touched, so no
group is reached by surprise; `/api/status` shows how far the phone got.

`scripts\verify-all.ps1` runs every check in one go and prints a summary.

Nothing needs a phone to be *proved*, either: `scripts\rehearse.ps1` drives a real
release binary against the offline mock and checks twenty-one steps - a challenge,
an approval, the credential exchange, the read-only self check, three sends by path
(text, image, voice - a video joins them when `--video` names a file)
and one by url, a group text and its roster, the round trip, four process starts
(one killed mid-challenge, one reusing the session, one renewing after a refusal
that escalates through a phone push, one after a logout), and the event stream.

```text
$ wxapi --state-dir ./state --port 8765
  <QR + login link printed in the console>
  scan it with WeChat once, then:

  GET  /api/status                      # account, counts, challenge age, scan phase
  GET  /api/qr                          # the current challenge, image/png
  GET  /api/chats                       # conversations + unread counts
  GET  /api/contacts      ?refresh=1    # address book
  GET  /api/groups                      # groups only
  GET  /api/room         ?peer=...      # group roster, owner, admins
  GET  /api/messages     ?peer=...      # local history
  POST /api/sync                        # sync now
  POST /api/selftest                    # re-run the read-only check
  GET  /api/events                      # SSE: one event per stored message
  POST /api/probe/image  {"path":"a.jpg"}          # CDN upload, no message
  POST /api/send/text    {"to":"张三","text":"hi"}
  POST /api/send/image   {"to":"张三","path":"a.jpg"}
  POST /api/send/video   {"to":"张三","path":"a.mp4","seconds":3,"thumb":"frame.jpg"}
  POST /api/send/voice   {"to":"张三","path":"a.wav"}
  POST /api/send/file    {"to":"张三","path":"notes.txt"}   # an attachment
  POST /api/logout
```

Every media endpoint takes either `"path"` (a local file) or `"url"` (fetched
into `<state-dir>/incoming/` first and deleted after the send unless
`"keep": true`). `GET /api/events` is a text/event-stream of what the sync loop
stores: a `ready` event on connect, then one `message` event per message.

`to` accepts a raw username (`wxid_…`, `…@chatroom`) or a display name / remark
from the address book. An ambiguous name prints the candidates instead of
guessing, and an unknown one is a 404 rather than a silent misdelivery.

The challenge is good for about **three minutes** and is replaced automatically,
so read `login-qr.png` (or `/api/qr`) right before scanning.

## Service mode: `wxapid` (multi-tenant)

The binary above drives **one** account from the local machine. `wxapid` is the
same protocol behind a small service that hosts **many** bound accounts, keeps
them in SQLite, and is meant to be deployed in Docker and called over the
network.

```text
$ WXAPI_API_KEY=... wxapid          # binds 127.0.0.1:8080 by default
POST /v1/sessions                   -> {session_id, login_link, qr_url}
GET  /v1/sessions/{id}              -> pending / scanned / approved / bound
GET  /v1/sessions/{id}/qr.png       -> the QR a page can embed (no key)
GET  /v1/sessions/{id}/events        -> text/event-stream of new messages
GET  /v1/sessions/{id}/chats|contacts|messages
POST /v1/sessions/{id}/send/text|image|video|voice
DELETE /v1/sessions/{id}            -> logout, drop the session's data
```

`docker build -t wxapid .` and `docker compose up -d` are wired up in the repo;
configuration is all environment (`WXAPI_API_KEY`, `WXAPI_DB`, `WXAPI_PUBLIC_URL`,
`WXAPI_DEVICE_NAME`, `WXAPI_WEBHOOK_URL`, …). New messages can be streamed over
SSE **or** POSTed to a webhook. Full contract, error codes and safety notes:
[docs/INTEGRATION.md](docs/INTEGRATION.md); the webhook body and signature:
[docs/WEBHOOK.md](docs/WEBHOOK.md); deploying it on Railway:
[docs/RAILWAY.md](docs/RAILWAY.md) (a volume on `/data` and one replica).

## Why this shape

The native client protocol is the only surface that gives a *personal* account
(not a bot namespace) the things a client has: the conversation list with unread
state, the address book, and media sending to contacts and groups — from a
headless process, on Linux. It is also the surface the installed Windows client
uses, so the client's own configuration on disk is ground truth for it.

## Architecture

| crate | responsibility |
| --- | --- |
| `wxproto` | the whole protocol, from TCP up |
| `wxapi` | `axum` HTTP server, console QR login, local state |

Inside `wxproto`:

| module | responsibility |
| --- | --- |
| `mmtls` | MMTLS: handshake, records, long link, plaintext-HTTP short link, pinned P-256 pins |
| `business` | mm header, prelogin ECDH envelope, authenticated packet framing |
| `protobuf` | WeChat's schemaless numbered protobuf primitives |
| `crypto` | ECDH (P-256/P-224), AES-GCM/CBC/ECB, HKDF, header checksum, RSA-1024 |
| `notice` | the native `notice_id` header hash (known-answer tested) |
| `wire` | typed CGI payloads: QR login, auth, NewSync, contacts, rooms, send |
| `client` | login state machine and account operations |
| `media` | CDN credentials, encrypted uploads, image/video payloads |
| `silk` | voice notes, over the vendored SILK SDK |
| `qr` | decode the QR PNG, render it to a terminal |
| `store` | on-disk account state so a phone scan is needed only once |

Wire shape of one call:

```text
TCP :80 to long.weixin.qq.com      (once, then the ticket is cached ~50 min)
  MMTLS handshake 0xf104: ECDHE P-256 x2, pinned server ECDSA, Finished, NOOP
  -> resumption ticket + access PSK
TCP :80 to short.weixin.qq.com
  POST /mmtls/<random>  body = early-data records under the ticket PSK
    -> business envelope (AES-192-GCM over an ECDH secret, zlib)
       -> mm header (0xbf, flags, return code, cookie, cgi, lengths, checksum,
          notice_id) + the CGI payload, AES-128-CBC or AES-192-GCM
```

The login flow is the only one on the *prelogin* envelope (mode 12); it needs no
session keys, which is why a QR challenge can be requested before the account is
authenticated.

## What is verified

Live against the real service, from this repo's code (see
[`docs/ANALYSIS.md`](docs/ANALYSIS.md) for the evidence trail):

* MMTLS handshake, including the pinned server ECDSA signature and both
  Finished MACs, and the mandatory NOOP proof;
* ticket issuance and the short-link early-data exchange;
* business envelope `return_code == 0` with the expected `cgi` and mode;
* a real `getloginqrcode` challenge whose QR decodes to
  `http://weixin.qq.com/x/…`.

* the CGI header number is advisory: the service routes on the URL path, so an
  arbitrary number still reaches the CGI and every reply comes back labelled with
  the service's own number;
* `secmanualauth`, `extdeviceuploadlaninfo` and `pushloginurl` parse our requests
  and answer with a business error when given fabricated credentials, which is
  how the auth, LAN and saved-device layouts were checked without a scan.

81 tests cover the primitives, every codec's known-answer vectors, an offline
mock of the whole post-login flow (login, contacts, sync, send, media, groups)
and the API surface including its routes over real HTTP.

## Status

[`docs/STATUS.md`](docs/STATUS.md) splits what is live-verified from what is
only unit-tested, and lists the faults that each cost a wasted scan.

## Quick start on this machine

`powershell
scripts
run.ps1                 # build, scan, self check, then text+image+voice to 张三
scripts
un.ps1 -NoBuild        # reuse the binary
scriptsuild.ps1               # just build (stops a running server first)
`

scripts\wxapid-smoke.ps1 does the same for the multi-tenant service, on a scratch
database (its boundary and session lifecycle, no phone).

scripts\rehearse.ps1 runs the whole walkthrough against the offline mock, with no
phone and no real challenge: it binds the mock on 127.0.0.1:80/:443, points the
binary at it, and checks twenty-one steps, including four process starts and the event stream.

`scripts\run.ps1 -TextOnly` sends only the text, for a first calmer pass. Running it again replaces
an instance that is already on the port; `-KeepExisting` keeps it instead, which is
what you want for a second instance on another `-Port`.

The scripts\run.ps1 -h-style options are in the file header. On Linux the scripts
are unnecessary.

## Build

Linux (no extra setup):

```bash
cargo build --release
```

Windows with the `windows-gnu` toolchain needs a mingw-w64 on `PATH` for
`dlltool`/`as`/`gcc`, and the toolchain's own self-contained `gcc` as linker:

```powershell
$sc = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
$env:PATH = "C:\tools\mingw\w64devkit\bin;$sc;$env:PATH"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "$sc\x86_64-w64-mingw32-gcc.exe"
$env:CC = "C:\tools\mingw\w64devkit\bin\gcc.exe"
cargo build --release
```

`wxproto` builds without the `voice-silk` feature too, in which case voice notes
must already be SILK.

## Notes on safety

The account is shared with a real client, so the API is deliberately slow: the
sync cadence is 8–30 s and follows the interval the service itself asks for in a
heartbeat (8 s for eight polls after a message arrives, 20 s after a failure),
the handshake is cached for ~50 minutes, the prelogin calls retry once on a
transport hiccup while the authenticated ones do not - a resent media range could
duplicate a message - and the credential exchange is retried in place so a scan
that gets as far as approval is not spent again. Credentials are
written to `state/account.json` after a first successful login, so the scan is
needed once.

## Licence

MIT, see [LICENSE](LICENSE). Third-party components:
[THIRD-PARTY.md](THIRD-PARTY.md).

## Layout

```
crates/wxproto/src/     protocol implementation
crates/wxproto/vendor/  SILK SDK, verbatim (see THIRD-PARTY.md and its LICENSE files)
crates/wxapi/src/       HTTP API + console login
docs/API.md             the HTTP surface: paths, bodies, answers, errors
docs/RUNBOOK.md         step by step: scan, what to expect, what to do
docs/STATUS.md          what is proven vs not, and why
docs/PROTOCOL.md        byte-level protocol reference
docs/CGI-NUMBERS.md     the client's own cgi table vs the numbers we send
docs/VERIFY.md          ordered verification walkthrough
docs/ANALYSIS.md        what was learned from the installed client
docs/spec/              condensed wire specs used while reimplementing
```