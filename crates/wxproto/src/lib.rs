//! # wxproto — WeChat 4.x native client protocol, written from scratch
//!
//! This crate speaks the wire protocol that the official WeChat desktop client
//! ("Weixin" 4.x, `ilink`/`micromsg` generation) speaks, so a plain Rust
//! process can log in with a QR code and then use the account exactly like a
//! client would:
//!
//! ```text
//! TCP :80  ->  MMTLS record layer (custom TLS-like tunnel, version 0xf104)
//!          ->  business envelope (AES-192-GCM over an ECDH-shared secret)
//!          ->  /cgi-bin/micromsg-bin/<cgi> request, WeChat "mm protobuf"
//! ```
//!
//! Everything below is implemented locally: no official binary, no injected
//! DLL, no UI automation, no OpenSSL. That makes it portable to Linux, which is
//! the point.
//!
//! ## Layers
//!
//! | module | responsibility |
//! | --- | --- |
//! | [`protobuf`] | WeChat's protobuf primitives (numeric tags, no schema) |
//! | [`crypto`] | ECDH, AES-GCM/CBC, HKDF, checksum, pinned ECDSA verification |
//! | [`notice`] | the native `notice_id` header hash |
//! | [`mmtls`] | MMTLS handshake, records, long-link and short-link exchanges |
//! | [`business`] | packet headers, prelogin ECDH envelope, authenticated packets |
//! | [`wire`] | typed CGI payloads (login, sync, contacts, send) |
//! | [`client`] | the login state machine and account operations |
//! | [`media`] | CDN uploads for images, video and voice notes |
//! | [`store`] | on-disk account state so a scan is only needed once |
//!
//! ## Protocol constants that are pinned
//!
//! * MMTLS record/handshake version `0xf104`, P-256 ECDHE with two offered shares.
//! * Server ECDSA P-256 public keys are pinned per certificate version
//!   (5 and 1000), see [`mmtls::PINNED_SERVER_KEYS`].
//! * Business/account envelopes use a *different* pinned ECDH point per region
//!   (10014 global, 50005 mainland), see [`business`].
//! * The client profile advertises `UnifiedPCLinux x86_64` with the
//!   `client_version` word of WeChat 4.1.13.26.

// The only `unsafe` is the SILK C codec's FFI boundary (`silk.rs`).
#![deny(unsafe_code)]

pub mod business;
pub mod client;
pub mod crypto;
pub mod media;
pub mod mmtls;
pub mod notice;
pub mod protobuf;
pub mod qr;
pub mod silk;
pub mod store;
pub mod wire;

/// Upper bound for a single decoded protocol message.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Hosts the native client is allowed to talk to.
pub const DEFAULT_LONG_HOST: &str = "long.weixin.qq.com";
pub const DEFAULT_SHORT_HOST: &str = "short.weixin.qq.com";
/// Both the long link and the plaintext-HTTP short link use port 80; the
/// payload itself is always inside an MMTLS record.
pub const NATIVE_PORT: u16 = 80;

pub use client::{
    AccountState, Client, DeviceProfile, LoginAttempt, LoginStatus, PendingAuth, PendingQr,
    CLIENT_VERSION, DEVICE_TYPE,
};
pub use wire::{AddMessage, Contact, RoomRoster, SendReceipt, SyncBatch};
pub use qr::console_qr;
pub use store::AccountStore;
