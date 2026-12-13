//! Download a media URL to a local file, so the send paths can stay path-based.
//!
//! The API accepts either a local `path` or a `url`; a URL is fetched into
//! `<state-dir>/incoming/` with a generated name, handed to the existing send
//! code, and (unless the caller asks to keep it) deleted afterwards.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Hard ceiling for one download. A WeChat image or video is far below this,
/// and the cap is enforced while streaming, not from a Content-Length that the
/// remote side controls.
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub struct Downloaded {
    pub path: PathBuf,
    pub content_type: String,
    pub bytes: usize,
}

/// Fetch `url` into `dir` and return where it landed.
pub async fn download(url: &str, dir: &Path, max_bytes: u64) -> Result<Downloaded> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        bail!("url must start with http:// or https://");
    }
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("wxapi/0.1 (+native protocol client)");
    // No SOCKS5 here on purpose: this fetches media from an arbitrary public
    // host, not from WeChat, and the residential gateway only slows it down.
    let client = builder.build().context("build the download client")?;

    let mut response = client.get(url).send().await.context("request failed")?;
    let status = response.status();
    if !status.is_success() {
        bail!("remote returned HTTP {status}");
    }
    if let Some(len) = response.content_length() {
        if len > max_bytes {
            bail!("remote file is {len} bytes, over the {max_bytes} byte limit");
        }
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let path = dir.join(file_name(url, &content_type));
    let mut file = tokio::fs::File::create(&path)
        .await
        .with_context(|| format!("create {}", path.display()))?;

    let mut bytes = 0usize;
    let mut outcome = Ok(());
    while let Some(chunk) = response.chunk().await.context("read the body")? {
        bytes += chunk.len();
        if bytes as u64 > max_bytes {
            outcome = Err(anyhow::anyhow!("download exceeded {max_bytes} bytes"));
            break;
        }
        if let Err(e) = file.write_all(&chunk).await {
            outcome = Err(anyhow::Error::from(e).context("write the body"));
            break;
        }
    }
    let _ = file.flush().await;
    drop(file);
    if let Err(e) = outcome {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e);
    }
    if bytes == 0 {
        let _ = tokio::fs::remove_file(&path).await;
        bail!("remote returned an empty body");
    }
    Ok(Downloaded {
        path,
        content_type,
        bytes,
    })
}

/// A safe, collision-resistant name: the URL's last segment when it looks like
/// a file name, otherwise a name derived from the content type.
fn file_name(url: &str, content_type: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    // Only the path matters: "https://host" and "https://host/" have no file
    // name, and a bare host segment must not become one.
    let path = without_query
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(without_query);
    let path = path.split_once('/').map(|(_, tail)| tail).unwrap_or("");
    let last = path
        .rsplit('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or("download");
    let mut stem: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    while stem.starts_with('.') {
        stem.remove(0);
    }
    if stem.is_empty() {
        stem.push_str("download");
    }
    if stem.len() > 80 {
        stem.truncate(80);
    }
    let has_extension = stem
        .rsplit_once('.')
        .map(|(_, ext)| !ext.is_empty() && ext.len() <= 5 && ext.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or(false);
    if !has_extension {
        let ext = match content_type {
            "image/jpeg" => ".jpg",
            "image/png" => ".png",
            "image/gif" => ".gif",
            "image/webp" => ".webp",
            "image/bmp" => ".bmp",
            "video/mp4" => ".mp4",
            "video/quicktime" => ".mov",
            "video/webm" => ".webm",
            "audio/wav" | "audio/x-wav" => ".wav",
            _ => "",
        };
        stem.push_str(ext);
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    format!("{stamp}-{stem}")
}

#[cfg(test)]
mod tests {
    use super::file_name;

    #[test]
    fn names_are_sanitised_and_get_an_extension() {
        let jpg = file_name("https://example.test/a/b/photo.jpg?x=1", "image/png");
        assert!(jpg.ends_with("-photo.jpg"), "{jpg}");

        let typed = file_name("https://example.test/download", "image/jpeg");
        assert!(typed.ends_with("-download.jpg"), "{typed}");

        let messy = file_name("https://example.test/../../etc/passwd", "text/plain");
        assert!(!messy.contains('/'), "{messy}");
        assert!(messy.ends_with("-passwd"), "{messy}");

        let empty = file_name("https://example.test/", "");
        assert!(empty.ends_with("-download"), "{empty}");
    }
}
