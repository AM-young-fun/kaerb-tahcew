//! The offline mock as a process, so the *binary* can be rehearsed against it.
//!
//! The tests already drive `wxapi`'s handlers; this makes the same trip from the
//! outside - `wxapi --long-host 127.0.0.1 --short-host 127.0.0.1` - so a change
//! that only breaks the binary (argument wiring, the login task, the console
//! output) is caught without spending a real challenge.
//!
//! ```text
//! cargo run --example mock_server                 # bind 127.0.0.1:80 and :443
//! wxapi --long-host 127.0.0.1 --short-host 127.0.0.1 --verify --state-dir ./rehearsal
//! ```
//!
//! The mock approves the challenge on its own, so nothing needs a phone.

#[path = "../tests/mock/mod.rs"]
// The module carries helpers only the tests reach for.
#[allow(dead_code)]
mod mock;

use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // The binary pins the server's key from the PEM this mock generated.
    let server = Arc::new(mock::Mock::new()?);
    let pem_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rehearsal-server-key.pem".to_string());
    std::fs::write(&pem_path, &server.longterm_pem)?;
    println!("mock listening on 127.0.0.1:80 and :443; server key -> {pem_path}");

    let (_business, _cdn) = mock::start(server.clone()).await?;
    println!("contactsync, sends, media and the CDN all answer; runs for an hour");
    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    println!(
        "counters: sent_text={} sent_images={} sent_voices={} sent_videos={} heartbeats={}",
        server.state.lock().unwrap().sent_text.len(),
        server.state.lock().unwrap().sent_images,
        server.state.lock().unwrap().sent_voices,
        server.state.lock().unwrap().sent_videos,
        server.state.lock().unwrap().heartbeats,
    );
    Ok(())
}
