//! Media support: CDN routing, encrypted uploads, and the image/video/voice
//! send metadata.

use crate::client::Client;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredContact {
    pub username: String,
    pub nickname: Option<String>,
    pub remark: Option<String>,
    pub is_group: bool,
}

impl StoredContact {
    /// Best human-readable name, falling back to the raw identity.
    pub fn display(&self) -> &str {
        self.remark
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(self.nickname.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or(&self.username)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredChat {
    pub peer: String,
    pub display: String,
    pub unread: u32,
    pub last_text: String,
    pub last_at: u32,
    pub is_group: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub peer: String,
    pub from: String,
    pub outgoing: bool,
    pub message_type: i32,
    pub text: String,
    pub at: u32,
}

/// What a media send did, for the API to report back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediaOutcome {
    pub accepted: bool,
    pub message_type: u32,
    pub code: Option<i32>,
    pub server_message_id: Option<String>,
    pub uploaded_bytes: usize,
    pub file_id: String,
}

/// Send a JPEG/PNG (or any image the official client accepts) to a peer.
pub async fn send_image(_client: &Client, _destination: &str, _path: &Path) -> Result<MediaOutcome> {
    anyhow::bail!("media: image support not wired yet")
}

/// Send an MP4 to a peer, with `seconds` as the reported play length.
pub async fn send_video(
    _client: &Client,
    _destination: &str,
    _path: &Path,
    _seconds: u32,
) -> Result<MediaOutcome> {
    anyhow::bail!("media: video support not wired yet")
}

/// Send a voice note. `path` must already be SILK; `duration_ms` is reported.
pub async fn send_voice(
    _client: &Client,
    _destination: &str,
    _path: &Path,
    _duration_ms: u32,
) -> Result<MediaOutcome> {
    anyhow::bail!("media: voice support not wired yet")
}
