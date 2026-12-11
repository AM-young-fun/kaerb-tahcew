# Status — what is done, what is proven, what is not


**Last full verification: 2026-12-11 06:50**, on this commit. 81 tests pass
(summed from the suites' own `test result: ok. N passed` lines), clippy is clean,
the `wxapi` rehearsal is 21 of 21 against a real release binary, the `wxapid`
smoke is 19 of 19 on a scratch database, the three live probes still behave
as their claims say, and `wxapid`'s auth boundary is checked route by route.
Nothing below is a claim older than that unless it says so.

`scripts\verify-all.ps1` produces this line: it runs the lot - tests, clippy, the
offline rehearsal, the daemon smoke and (unless `-SkipLive`) the three live probes -
and exits non-zero on the first red. Seven checks, no phone, no message sent.

Honest split, because "tests pass" and "the server accepted it" are different
claims. Everything below is from this session on this machine.

## The six requested capabilities

(and a seventh once they worked: `POST /api/send/file`, the `appmsg` attachment. It is
not in the brief, so it is built and rehearsed but not part of the scan-day list.)

## The six requested capabilities

| # | requirement | implementation | live-verified |
| --- | --- | --- | --- |
| 0 | server prints a login link and a QR, scan to log in | `wxapi` console QR + `GET /api/qr` + `.wxapi/login-link.txt` | **yes** (real challenge requested and decoded) |
| 1 | conversation list with new-message state | `GET /api/chats`, NewSync + `Type 51` read controls | no (needs a session) |
| 2 | contact list | `GET /api/contacts`, `contactsync` then `initcontact` fallback | no |
| 3 | send text to a contact | `POST /api/send/text`, `newsendmsg` | no |
| 4 | send image to a person or group | `POST /api/send/image`, CDN upload + `uploadmsgimg` | no |
| 5 | send video to a person or group | `POST /api/send/video`, CDN upload + `uploadvideo` | no |
| 6 | send voice to a person or group | `POST /api/send/voice`, SILK encode + `uploadvoice` | no |

Group sending is the same code path with a `…@chatroom` destination; nothing is
group-specific except the recipient string and the CDN `touser`.

## Proven against the real service

From this repo's own code, over the network:

* MMTLS handshake: ClientHello, ServerHello, ECDHE, the server's ECDSA signature
  verified against the pinned public key, both Finished MACs, and the NOOP proof;
* resumption ticket issuance and the short-link early-data exchange;
* the business envelope: `return_code == 0`, expected `cgi` and mode 12, payload
  decrypted and inflated;
* a genuine `getloginqrcode` challenge, whose QR decodes to
  `http://weixin.qq.com/x/…` and whose PNG renders in the terminal;
* the observable lifecycle: a challenge polled to expiry, replaced, with the
  previous one still polled from the ring;
* `-301` was really returned once (that is how the redirect handling was found).

Replayed offline, from captured bytes: the whole prelogin envelope, signature
verification and QR parse (`fixtures/live-getloginqrcode.json`).

Re-run against the live service after all the later work, so the claims are not
stale: the prelogin AAD/layout search still matches on its first candidate and
misses the others, requesting CGIs 502/232/999/1 each returns a real challenge
whose reply is nevertheless labelled 502 (routing is by path, the number is
advisory), and the authenticated probes with a fabricated session still answer
`-13` with an empty payload.

## Not yet exercised against the server

The self check also exercises the CDN half for free: it synthesises a PNG and
runs the whole getcdndns -> endpoint -> AES-128-ECB -> /uploadv3 chain without
submitting a message, so the first real image is not also the first test of the
upload path. Only uploadmsgimg itself stays unproven.

Everything behind a phone approval: `secmanualauth` completion, the `-301`
retry, contact bootstrap, `getcontact`, NewSync decode, `newsendmsg`, the CDN
upload and the three media submits, `getcdndns`, and the LAN challenge upload.

These are covered by unit tests and known-answer vectors, and the media key set
is asserted key-by-key, but no server has accepted them yet.

## Why a scan is the only missing step

The account is shared with the official client, so the login state was not
invented: the native session cannot be lifted out of the running Windows client
(its key derivation is internal), so the client logs in once and then keeps its
own `state/account.json`.

Seven things that each cost a wasted scan, all fixed and committed:

1. `-301` "switch IDC" was treated as a failure — now follows the redirect once,
   reusing the request bytes.
2. An approved-but-unexchanged login was lost on restart — now persisted before
   the exchange and retried first.
3. The QR was replaced every 110 s on a timer — now only when the server says it
   expired, with a long backstop.
4. A LAN risk challenge was taken as approval, so the exchange failed for lack
   of credentials — now answered and left `Scanned`.
5. A restart invalidated the QR — now the live challenge is persisted and
   resumed (verified: the link survives a restart).
6. A stale saved session had no recovery — now `secautoauth` renews with no scan.
7. The login gave up after 15 minutes — now 24 h, so waking up late still works.

## Faults found by reading spec against code, not by a scan

Each of these passed every test the repo had - because the offline mock mirrors
the encoder, so a shared mistake passes either way. They were found by walking the
condensed spec against the implementation, and each now has a test that asserts the
literal field order or rule:

* the room decoder read field 4 (a *delta*) as the member list, so a roster would
  have come back partial; field 7 is the full one, field 6 its count;
* a voice note's later ranges never carried the message id, which only non-final
  replies supply (field 7) and a continuation must repeat (field 6);
* the image and video request field orders had never been pinned - including that
  field 23 is height *before* field 24 width, and that the video's field 2 is a bare
  client id where the image's is an `sk`;
* the video request's field 26 hashed a length-many zero buffer instead of the real
  bytes, which is only right for an all-zero file;
* `decode_contacts` ignored the declared count and the per-slot result codes, so a
  short or long reply misaligned silently and any empty identity was skipped
  regardless of the code;
* the sync loop never sent the heartbeat that the call order lists, and ignored the
  interval the service asks for; `decode_heartbeat` also required both hint fields;
* `/api/qr` served the PNG with no content type, so a browser downloaded it;
* a logout left the process with a `login_link` nobody was polling, and
  `state/device.json` was regenerated per challenge instead of per installation;
* a fresh `--state-dir` made every save fail silently, because `std::fs::write`
  does not create the directory.

## Risk posture

| concern | handling |
| --- | --- |
| the account is shared with the official client | handshake cached ~50 min; the sync cadence follows the service's own heartbeat hint, clamped to 8-30 s (8 s for eight polls after a message, 20 s after a failure); < 1 small request/s while waiting for a scan |
| a fresh login may displace another desktop login | only the scan does that; requesting a challenge is free |
| duplicate messages | nothing is auto-resent after a submit: a prelogin call retries once, an authenticated one does not, because a resent media range could put a second copy in front of the contact. `--verify` stops at one text (plus one image, video and voice unless `--text-only`), all to one contact |
| a wrong recipient | `--verify` resolves the contact from the address book and sends nothing if it is not found |
| media before the risky half | `POST /api/probe/image` uploads to the CDN without sending |
| the official client's data | **read only**. Every write lands in the state dir (account, device, challenge, cursor, `incoming/`) or in `.wxapi/`; nothing under WeChat Files is created, moved or removed. The only things read from there are the smallest cached `.mp4` for the video test and, during the analysis, the client's own config |

## How to run

```powershell
scripts\run.ps1                 # build, print the QR, scan, then self check + text/image/voice
scripts\run.ps1 -Media a.jpg    # likewise, but probe the CDN then send one image
```

On Linux, `cargo build --release` and `wxapi --verify` directly; the scripts only
exist to set up the Windows-gnu toolchain.

## Building without the SILK C encoder

`cargo check -p wxproto --no-default-features` used to fail: the feature-on
`encode_pcm` was never `#[cfg]`-gated, so with the feature off it collided with the
fallback, called an `extern` that was not declared, and reached for a `bail!` that was
not imported. Fixed, and now checked two ways:

    cargo check -p wxproto --no-default-features
    cargo check -p wxproto --target x86_64-unknown-linux-gnu --no-default-features

The second is the useful one for the stated target: it type-checks the whole
protocol crate for Linux without a Linux linker or C compiler, since that
configuration has no C left in it. The only Linux piece it does not cover is the
vendored SILK build (and `libsqlite3-sys` / `ring`), which need a Linux `cc`.

## Remaining assumptions

* The two CGI numbering tables (legacy id in the mm header, modern id in the
  long-link envelope command) are handled by sending everything over the short
  link, where only the header id matters.
* The image upload sends the standard object as the main one (no separate
  original), so `cdnbigimgurl` is empty and `hdlength` 0.
* Voice needs SILK input; a 16 kHz mono WAV is converted, anything else must
  already be SILK.

## A code lives about three minutes

The service expires a challenge within roughly three minutes and answers -2007,
which is what the console's 登录码已失效（login poll returned -2007） line means.
The file is replaced that often, the console announces each challenge with its
age, and /api/status carries challenge_age_seconds. An older claim in the
runbook (eighteen minutes) was wrong: the ring keeps polling old challenges, but
it does not bring an expired one back.

## Group catalog

syncsimplechatroomdata (15595) is implemented and its page is merged into the
contact list, so /api/groups and sending to a room by name do not depend on the
address book containing the group. The paging guard is the documented one: stop
when the reply says no more, when the cursor does not move, or when it comes back
empty.

## The HTTP surface

[docs/API.md](API.md) documents every path, body, answer and error code, taken
from the handlers: the login and status calls, the read calls, the four sends and
the CDN probe, plus what each field means.

## The group text went through

At the user's instruction, one text was sent to the group and nothing else:

```
POST /api/send/text  {"to":"<room>@chatroom","text":"[wxapi] 接口连通性测试，请忽略"}
-> accepted true, code 0, client_id_matches true, destination_matches true,
   server_message_id 6891668386556242931
```

That closes the last capability the brief listed: text, image, video and voice to a
person, and text to a group, all confirmed by the server on the live account. Group
*media* (image/video/voice to a room) is implemented and rehearsed against the mock but
has not been sent to a live room - one message at a time, as the user asked.

## Groups on the live account

`GET /api/groups` answered `[]` while a group chat sat in the chat list. The reason is
not a decode bug: `contactsync` is rejected with `-2` on this account, the fallback
`initcontact` returns exactly four identities, and this account really does have four
contacts - the room simply is not one of them. A group the account is in is not
guaranteed to be in the address book.

`refresh_contacts` now folds the `@chatroom` peers seen in the chat list into the
address book, so `/api/groups` lists them and a send can resolve a room by name. Live
afterwards, read-only: one group, `member_count` 5, owner present, five members listed
by `GET /api/room`.

Sending to that group has **not** been done: it is the one step the brief asked to
defer until the rest worked, and it is visible to everyone in the room.

## The size limits, audited against the spec's table

The ceiling bug was one row of a table, so every other limit was compared to it
afterwards. They match:

| spec | code |
| --- | --- |
| `MAX_MESSAGE_BYTES` 16 777 216 | `MAX_MESSAGE_BYTES` 16 MiB |
| `MAX_CDN_BODY` 2 097 152 | `MAX_CDN_BODY` 2 MiB |
| `MAX_NATIVE_UPLOAD_BYTES` 26 214 383 | `MAX_UPLOAD_BYTES` 25 MiB - 17 |
| `MAX_RESERVED_FILE_BYTES` 536 870 912 | `MAX_RESERVED_BYTES` 512 MiB (files only) |
| `UPLOAD_CHUNK` 65 536 | `UPLOAD_CHUNK` 65 536 |
| `VOICE_UPLOAD_CHUNK_BYTES` 32 768 | `VOICE_CHUNK` 32 768 |
| `MAX_RECORD_PLAINTEXT` 65 519 | `MAX_RECORD_PLAINTEXT` `u16::MAX - 16` |
| voice plaintext 456 010 | `MAX_VOICE_BYTES` 456 010 |

The one that did not match was the object ceiling, which guarded images, videos and
files alike and is now split. Nothing else in that table is off.

## Files above 25 MiB used to be unsendable

Found while wiring the reservation: `Object::prepare` guarded the *whole* object at
`25 MiB - 17`, so a 27 MiB file failed with `media object too large` before any
request left the machine - and so would a 27 MiB video, since the same guard serves
them. The ceiling is now a parameter: the spec's `MAX_RESERVED_FILE_BYTES` (512 MiB)
for files, the old value for everything else, and the voice path keeps its own byte
check before it.

With that out of the way, a file above the descriptor bound takes the reservation path
of section 3.5 first - `sendfileuploadmsg`, whose token and `overwrite_newmsgid` go
into the descriptor with `encryver 0` - and the rehearsal sends a real 27 MiB file
through it. Whether the *server* wants a reservation at exactly this size is still a
live question; the spec's bound is what is implemented.

## A start-up outage no longer ends the session

Pointed at an unreachable service (`--long-host 127.0.0.1` with nothing on :80), the
process used to print the banner, fail the first `getloginqrcode`, and **end its login
task** - the API stayed up, `login_link` stayed null, and nothing was ever polled
again. A VPN flap or a DNS hiccup at start-up was a silent dead session.

It now retries every five seconds, counting the failures in the message, and resets
the count on success. Verified against the same dead host: three retries in eighteen
seconds, API answering throughout.

## Verified against the real service (2026-12-11)

A real account scanned the QR, the session resumed across restarts without a second
scan, and the walkthrough ran on the live service. Server message ids as returned:

| step | result |
| --- | --- |
| read-only self check | 17 contacts, heartbeat ok |
| CDN self check (no message) | `uploaded: true` against the two real endpoints |
| SILK encoder | 4230 bytes, `\x02#!SILK_V3` |
| text | accepted, id `8275660292518663123`, `dest_ok` and `client_id_ok` both true |
| image | accepted, id `4562132248780898053`, 128 206 bytes |
| video | accepted, id `5955267111349540092`, 212 887 bytes |
| voice | accepted, id `9058002224595933084`, 2889 bytes |

Every message went to the one contact the brief allows, and nothing went to a group.

### The two bugs the live run found, both now fixed

**Message ids were narrowed to u32.** The voice path kept the server id in a `u32`
and the first live reply overflowed it (`number too large to fit in target type`).
Real ids are u64 - the live text was `8275660292518663123` - and the mock had always
answered with a small number, so no rehearsal could have caught it. The whole voice
path is `u64` now, and the mock answers with `8275660292518663123` so it stays
covered.

**Every video arrived with a black preview.** `send_video` built its thumbnail with
`image::load_from_memory`, an image decoder that can never parse an MP4, so the call
always failed and a silent fallback uploaded a 320x240 **black** JPEG as the bubble's
preview. The first live video therefore looked black on the recipient's phone - and
would have on every video after it. `send_video` now takes an optional JPEG thumbnail
(`POST /api/send/video` carries it as `thumb`), the fallback warns instead of
pretending, and a live video with a real thumbnail was accepted afterwards (id
`2621724552102930803`).

Worth stating plainly because it is a design lesson: the walkthrough also used to take
its test video from the user's own WeChat cache ("the smallest mp4 found"). That meant a
real clip out of their chat history was uploaded and sent as though it were a fixture.
The sample is now named explicitly with `--video`, and the step is skipped otherwise.

**The black video was a stub file, not the protocol.** After the thumbnail fix the
recipient still saw a black picture with a correct duration and a working progress bar.
The reason: the sample was taken from WeChat's own cache, and that cache keeps an mp4
whose `moov` is complete while its `mdat` holds almost nothing - 198 KB with **7** H.264
start codes, i.e. a frame or two. A player reads the duration from `moov`, finds no
frames, and renders black. `scripts/inspect_mp4.py` now answers the question in a second;
the cached file reads "looks like a stub", a complete clip reads "looks like real video".

So video messages work when the file is a real video: a neutral 593 KB system clip (531 KB
of `mdat`, 35 start codes) was accepted as id `6092209095383629607`. The recipient
confirmed it **plays normally**, which closes the video capability for real: the same
upload, encryption and descriptor path as the image, with a file that actually has
frames in it. The image sending on
the same upload and encryption path had already proved that path is sound.

**The carrier sometimes closes without answering.** Twice during the live run a
request came back as zero bytes (logged as `empty reply`, once from
`sgshort.wechat.com`), which the client reported as `shortlink response has no header
terminator` and gave up on. It now retries **once** on a fresh connection - and only
for the empty case, because an empty reply cannot have submitted anything, while a
retry after a partial answer could duplicate a message.

## What a mistake looks like

Checked live, because a bare status code is not an error message. Every one of these
is a code *and* a sentence someone can act on:

| mistake | answer |
| --- | --- |
| malformed JSON body | `400 Failed to parse the request body as JSON: …` |
| a body missing a field | `422 Failed to deserialize … missing field \`text\`` |
| a non-numeric `limit` | `400 Failed to deserialize query string: limit: invalid digit` |
| a recipient that resolves to nothing | `404 no contact matches "nobody"; call GET /api/contacts?refresh=1 first` |
| an authed call before a scan | `502 not logged in` |

The recipient one is the shape worth copying: it names the input, and says which call
would fix it.

## How far the Linux claim is verified here

The target is Linux, and this machine is Windows. What was actually done, in order
of strength:

* `cargo check -p wxproto --target x86_64-unknown-linux-gnu --no-default-features`
  passes: the whole protocol crate type-checks for Linux, no Linux linker or C
  compiler needed, because that configuration has no C left in it. It found a real
  bug (see above) the first time it was run.
* a full `--target x86_64-unknown-linux-gnu` check past the no-C boundary stops on
  the C dependencies - the vendored SILK, `libsqlite3-sys` and `ring` - which need a
  Linux `cc`.
* neither tool that could have supplied one is usable from this shell: Docker's
  engine answers 500 on every endpoint, and every `wsl` call returns "requires
  elevation" while approval prompts are off. No `zig`, `clang` or Linux `gcc` is on
  PATH either.

**And it is no longer the strongest evidence.** The container workflow builds the
image on `ubuntu-latest`, and its builder stage runs
`cargo build --release -p wxapi --bin wxapid` - so the whole workspace, the C
dependencies included (the vendored SILK, `libsqlite3-sys`, `ring`), is compiled on
Linux on every push, and every run so far is green.

So: Linux *building* is verified by CI, and so is *starting*: the workflow loads the
image it just built, runs it with an API key, and polls `/healthz` until it answers
(the step is called "the image starts and answers", and it passes). What remains for
Linux is a real account on a real box - which needs a scan, not a compiler.

The local cross-check above stays useful as the fast, offline version of the same
question.

## `wxapid` smoke-tested against the live service

The multi-tenant service mode had never been run on this machine. With a temp
database and an API key it starts, answers `GET /healthz` with
`{"ok":true,"service":"wxapid"}`, and `POST /v1/sessions` returns a real challenge:

```json
{"session_id":"77a1284d…","login_link":"https://login.weixin.qq.com/l/d2JuMXNJ…",
 "status":"pending","qr_url":"/v1/sessions/77a1284d…/qr.png","expires_in":900}
```

`GET /v1/sessions/{id}` reports that status and `GET /v1/sessions/{id}/qr.png`
returns `200 image/png` (3787 bytes), so the whole login hand-off works before a
phone is involved. Binding an account needs the scan, as with `wxapi`.

scripts\wxapid-smoke.ps1 reproduces all of this on a scratch database
(12 checks, no phone):

Its boundary behaves exactly as documented, checked route by route:

| request | answer |
| --- | --- |
| `GET /healthz` with no key | 200 |
| `GET /v1/sessions` with no key | **401** |
| `GET /v1/sessions` with a wrong key | 401 |
| `GET /v1/sessions` with `x-api-key` or `Authorization: Bearer` | 200 |
| `GET /v1/sessions/{id}/qr.png` with no key | 200 (public, so a page can embed it) |
| `DELETE /v1/sessions/{id}` without a key | 401 |
| `DELETE /v1/sessions/{id}` with the key | 204, and the session then answers 404 |
| `GET /v1/sessions/nope` | 404 |
| `GET …/chats` or `…/contacts` before a scan | 200 with what the session has (nothing yet) |
| `POST …/send/text` before a scan | 502 - a clear refusal, not a 500 |

### The daemon layer, audited for the bugs found elsewhere

`tenant.rs`, `db.rs` and `wxapid.rs` were read with the checklist that the earlier
bugs came from, and came out clean: no silent write failure (the database makes its
parent directory, unlike the old store), no swallowed `Result` on a state write, the
`.unwrap()`s are all mutex locks in non-poisoning paths, and the only
Windows-specific variable is `APPDATA`, for a path that has Linux fallbacks.

The smoke covers the list route too, which nothing had exercised - and my first
assertion for it was wrong (the route answers `{"sessions":[…]}` rather than a bare
array), which is the kind of thing only running it tells you.

### The image: built and published by CI

Docker's engine answers 500 on every endpoint here, so the build could not be run
locally. It does not need to be: the workflow in `.github/workflows/container.yml`
builds the same Dockerfile on every push to `main` and publishes it, and the first
three runs are green - login to ghcr succeeded with the workflow's own token (no
secret), the image built, and the tags are live:

    ghcr.io/am-young-fun/kaerb-tahcew:latest      also 0.1.0, 0.1, sha-<commit>

The `latest` manifest is a multi-arch index carrying `linux/amd64`. Every run so far
is green, **including the one triggered by the `v0.1.0` tag**, and the cache brings a
warm build down to about a minute. So the Dockerfile is no longer "reviewed by eye":
something has really built it, repeatedly, and the tag a release points at has an
image of its own.

The workflow started in `ci/` because the pushing token lacked the `workflow` scope;
this session's token has it, which is how the file moved under `.github/workflows`
at last.

Docker is installed here but its engine answers 500 on every endpoint and API
version (`dockerDesktopLinuxEngine` and `docker_engine`), and `wsl` reports it needs
elevation, so the build itself is unverified. The Dockerfile was read instead, and
the things that usually break a service image are right in it:

* `ca-certificates` in the runtime stage - without it the process cannot reach
  WeChat over TLS at all;
* the runtime binary is the only thing copied from the builder, onto
  `debian:bookworm-slim`, and the builder caches on the manifests so a code change
  does not rebuild every dependency;
* `WXAPI_DB=/data/wxapi.db` matches the declared `/data` volume, so the SQLite file
  and the temporary media live on the volume rather than in the container;
* `WXAPI_BIND=0.0.0.0` with the code's own refusal to start without
  `WXAPI_API_KEY`, so a careless `docker run` fails loudly instead of exposing an
  account on a public interface;
* `EXPOSE 8080` matches `WXAPI_PORT`.

## Rehearsed end to end, without a phone

scripts/rehearse.ps1 runs 	arget/release/wxapi.exe against the offline mock -
the *binary*, not the library - and checks each step: challenge, approval,
credential exchange, the read-only self check, all four sends with their receipts,
and the round trip. It needs no phone and spends no real challenge, so the
walkthrough can be proven at any time.

The twenty-one checks: challenge, approval, credential exchange (the mock refuses
the second call, so the in-place retry is what saves it), the read-only self check,
four sends by path, one send by url from a local HTTP source, a group text and its
roster, the round trip, a restart that keeps the same challenge, a restart that
reuses the saved session with no scan, a third that forces a stale session and
renews it, the SSE ready plus message events, a renewal that is refused once and escalates
through a phone push, and a logout that starts a fresh challenge.
