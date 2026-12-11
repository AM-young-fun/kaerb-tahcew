//! Encode a tone to SILK and write it, so a voice send can be exercised by hand:
//!
//!     cargo run --release --example silk_probe -- probe.silk 1000
//!
//! The output is a real `\x02#!SILK_V3` note; POST it to `/api/send/voice`.
use std::f32::consts::PI;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "probe.silk".to_string());
    let ms: u32 = std::env::args()
        .nth(2)
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let samples: Vec<i16> = (0..(16_000 * ms / 1000))
        .map(|i| {
            let t = i as f32 / 16_000.0;
            (6000.0 * (2.0 * PI * 440.0 * t).sin()) as i16
        })
        .collect();
    let silk = wxproto::silk::encode_pcm(&samples)?;
    std::fs::write(&path, &silk)?;
    println!(
        "wrote {} bytes of SILK to {} ({} ms, header {:02x?})",
        silk.len(),
        path,
        ms,
        &silk[..10.min(silk.len())]
    );
    Ok(())
}
