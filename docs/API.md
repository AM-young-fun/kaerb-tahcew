# HTTP API

Bound to `127.0.0.1` only. Everything is JSON in and JSON out, except `/api/qr`,
which is a PNG. Nothing needs a session; the authenticated endpoints answer
`502 not logged in` until the phone approves a scan and `200` afterwards.

Errors are `(status, message)` with the message as plain text:
`404` an identity that does not resolve, `502` the service or the session refused,
`422` a body that does not deserialize. The process is meant to be driven by a
script, so nothing is inferred: an ambiguous name prints its candidates instead of
guessing.

## Login

| call | what it does |
| --- | --- |
| `GET /` | one line, to check the port is alive |
| `GET /api/status` | see below |
| `GET /api/qr` | the current challenge, `image/png`. Read it right before scanning: a code lives about three minutes |
| `POST /api/selftest` | re-run the read-only check (contacts, sync, heartbeat, CDN probe, SILK encode). Sends no messages |
| `POST /api/logout` | tell the service, forget the account and the cursor, and start a fresh challenge |

`GET /api/status`:

```json
{
  "logged_in": false,
  "uin": null,
  "own_username": null,
  "contacts": 0,
  "chats": 0,
  "sync_cursor_bytes": 0,
  "login_link": "https://login.weixin.qq.com/l/…",
  "login_phase": "pending",
  "pending_auth": false,
  "challenge_age_seconds": 42,
  "last_sync_age_seconds": null,
  "sync_failures": 0,
  "device_name": "…"
}
```

* `login_phase` is `pending`, `scanned` or `approved` - how far the phone got.
  `null` before a challenge exists.
* `pending_auth` true means an approval is on disk whose credential exchange has
  not happened: **restart and it finishes, no new scan**.
* `challenge_age_seconds` is the code's age; past ~180 s expect a replacement.

The console prints the same link as a QR and as text, and `.wxapi/login-link.txt`
carries the link for a headless caller.

## Reading

| call | body |
| --- | --- |
| `GET /api/chats` | `{"chats":[{"peer","display","unread","last_text","last_at","is_group"}]}` - ordered by `last_at`, `unread` is the new-message state |
| `GET /api/contacts` | array of `{"username","display","nickname","remark","is_group"}`. `?refresh=1` refetches; otherwise a cached list is served |
| `GET /api/groups` | the same shape, groups only |
| `GET /api/room?peer=…@chatroom` | `{"peer","version","members":[{"username","display"}],"member_count","owner","admins","replace_admins"}` - a live `getchatroommemberdetail`, so it costs a request |
| `GET /api/messages?peer=…&limit=50` | local history, newest first (limit clamped to 1..1000, default 50): `{"peer","messages":[{"from","outgoing","type","text","at"}]}`. Local means what this process synced, not a server archive |
| `POST /api/sync` | sync once, now, and answer the counts |
| `GET /api/events` | server-sent events, so a caller can be pushed new messages instead of polling |

`peer` accepts a raw `wxid_…` / `…@chatroom`, a remark, a nickname or a display
name; `to` in the send bodies accepts the same.

### `GET /api/events`

`text/event-stream`. One `ready` event carries `{"ok":true,"logged_in":…}`, then
every message the sync delivers arrives as an event named `message`:

```json
{"type":"message","peer":"…","from":"…","outgoing":false,
 "message_type":1,"text":"…","at":1699999999}
```

`{"type":"lagged"}` means the subscriber fell behind the 512-slot buffer and
should re-read `/api/chats`. This is a convenience on top of the polling loop, not
a replacement: `/api/status` still reports sync health, and `GET /api/messages`
is still the history.

## Sending

All four take `{"to": "…"}` plus the payload, and answer
`{"to": "<resolved username>", "result": {…}}`. The `to` in the answer is what
actually received it, so an alias can be checked.

| call | extra fields |
| --- | --- |
| `POST /api/send/text` | `text` |
| `POST /api/send/image` | `path` - png/jpg, uploaded as the standard object |
| `POST /api/send/video` | `path` - mp4, `seconds` > 0 (the reported play time; the file is not transcoded) | **`thumb`**: a JPEG for the recipient's preview; without it the bubble is black. |
| `POST /api/send/voice` | `path` - 16 kHz mono WAV, encoded to SILK, or `duration_ms` for the reported length |
| `POST /api/send/file` | `path` or `url` - any file, sent as a WeChat `appmsg` attachment (message type 49). Files above 25 MiB would need a reservation. |
| `GET /v1/sessions/{id}/groups` / `GET /api/groups` | the rooms the account is in: address book first, then rooms seen in the chat list, with a display name each |
| `GET /v1/sessions/{id}/room?peer=…` / `GET /api/room?peer=…` | one room's roster: `members: [{username, display}]` (display is the nickname the server sends), `member_count`, `owner`, `admins`. Needs a live session |

Any of the four media bodies (and the probe) also accepts `url` instead of `path`:
the file is downloaded to `<state-dir>/incoming/` under a generated name, streamed
with a hard size ceiling, handed to the same send path, and deleted afterwards
unless `keep` is true. If both are given, `url` wins.

`result` carries the receipt: `accepted`, the server's message id, and checks that
the destination and client id came back as sent. **A send is not retried**: after
the request is out, an error is an uncertain outcome and a resend could put a
second copy in front of the contact.

Uploading without sending:

```
POST /api/probe/image  {"path": "a.jpg", "to": "…"}   # to is optional; url works too
```

This runs the whole `getcdndns` -> endpoint -> AES-128-ECB -> `/uploadv3` chain and
answers `{"to","report"}` with the CDN's own reply, so a CDN fault is found before
a message depends on it.

## Working an example

```powershell
# wait for the code, scan it, then watch the phase
curl -s http://127.0.0.1:8765/api/status
# once logged_in is true:
curl -s http://127.0.0.1:8765/api/contacts | ConvertFrom-Json | Select-Object -First 5
curl -s http://127.0.0.1:8765/api/chats    | ConvertFrom-Json
curl -s -X POST http://127.0.0.1:8765/api/send/text `
  -ContentType application/json -Body '{"to":"张三","text":"hi from the protocol"}'
curl -s http://127.0.0.1:8765/api/status   # chats should now include the thread
```
