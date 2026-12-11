//! SILK voice notes.
//!
//! WeChat voice messages are SILK streams with a `\x02#!SILK_V3` header. This
//! module wraps the vendored SILK SDK (see `vendor/silk`) so a 16 kHz mono WAV
//! can be turned into one, and reports the duration the message must advertise.

use anyhow::{ensure, Result};
#[cfg(not(feature = "voice-silk"))]
use anyhow::bail;
use std::path::Path;

pub const SAMPLE_RATE: u32 = 16_000;
const FRAME_SAMPLES: usize = 320;
const MAX_SAMPLES: usize = 60 * SAMPLE_RATE as usize;
#[cfg(feature = "voice-silk")]
const MAX_BYTES: usize = 512 * 1024;

#[cfg(feature = "voice-silk")]
extern "C" {
    fn wx_silk_encode(
        pcm: *const i16,
        samples: i32,
        out: *mut u8,
        capacity: i32,
        length: *mut i32,
    ) -> i32;
}

/// True if `input` already looks like a SILK stream.
pub fn is_silk(input: &[u8]) -> bool {
    input.len() >= 10 && (input[0] == 0x02 || input[0] == 0x03) && input[1..10] == *b"#!SILK_V3"
}

/// Encode mono 16-bit PCM at 16 kHz into a SILK voice note.
#[cfg(feature = "voice-silk")]
#[allow(unsafe_code)] // one call into the vendored C encoder
pub fn encode_pcm(pcm: &[i16]) -> Result<Vec<u8>> {
    ensure!(!pcm.is_empty() && pcm.len() <= MAX_SAMPLES, "voice length out of range");
    let mut out = vec![0u8; MAX_BYTES];
    let mut length = 0i32;
    let status = unsafe {
        wx_silk_encode(
            pcm.as_ptr(),
            pcm.len() as i32,
            out.as_mut_ptr(),
            out.len() as i32,
            &mut length,
        )
    };
    ensure!(status == 0, "SILK encoder failed with {status}");
    out.truncate(usize::try_from(length)?);
    ensure!(is_silk(&out), "encoder produced unexpected framing");
    Ok(out)
}

/// Read a PCM WAV and encode it. Returns the SILK bytes and the duration in ms.
pub fn encode_wav(path: &Path) -> Result<(Vec<u8>, u32)> {
    let raw = std::fs::read(path)?;
    let (pcm, rate) = parse_wav(&raw)?;
    ensure!(rate == SAMPLE_RATE, "voice WAV must be 16 kHz, got {rate}");
    ensure!(
        pcm.len() <= MAX_SAMPLES,
        "voice note longer than 60 seconds"
    );
    let frames = pcm.len().div_ceil(FRAME_SAMPLES);
    let duration_ms = u32::try_from(frames * 20)?.clamp(1, 60_000);
    Ok((encode_pcm(&pcm)?, duration_ms))
}

/// Minimal RIFF/WAVE reader for 16-bit mono PCM.
fn parse_wav(raw: &[u8]) -> Result<(Vec<i16>, u32)> {
    ensure!(raw.len() > 44 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WAVE", "not a WAV");
    let mut offset = 12usize;
    let (mut rate, mut channels, mut bits, mut data) = (0u32, 0u16, 0u16, None);
    while offset + 8 <= raw.len() {
        let id = &raw[offset..offset + 4];
        let size = u32::from_le_bytes(raw[offset + 4..offset + 8].try_into()?) as usize;
        let body = raw
            .get(offset + 8..offset + 8 + size)
            .ok_or_else(|| anyhow::anyhow!("truncated WAV chunk"))?;
        match id {
            b"fmt " => {
                ensure!(body.len() >= 16, "short fmt chunk");
                channels = u16::from_le_bytes(body[2..4].try_into()?);
                rate = u32::from_le_bytes(body[4..8].try_into()?);
                bits = u16::from_le_bytes(body[14..16].try_into()?);
            }
            b"data" => data = Some(body.to_vec()),
            _ => {}
        }
        offset += 8 + size + (size & 1);
    }
    let data = data.ok_or_else(|| anyhow::anyhow!("WAV has no data chunk"))?;
    ensure!(bits == 16, "WAV must be 16-bit");
    ensure!(channels == 1, "WAV must be mono");
    Ok((
        data.chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect(),
        rate,
    ))
}

/// Build an in-memory 16 kHz mono WAV around `pcm` (used by tests and callers
/// that decode audio themselves).
pub fn wav_from_pcm(pcm: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44 + pcm.len() * 2);
    let data_len = (pcm.len() * 2) as u32;
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
    out.extend_from_slice(&(SAMPLE_RATE * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for sample in pcm {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

#[cfg(not(feature = "voice-silk"))]
mod fallback {
    use super::*;

    pub fn encode_pcm(_pcm: &[i16]) -> Result<Vec<u8>> {
        bail!("wxproto was built without the `voice-silk` feature")
    }
}

#[cfg(not(feature = "voice-silk"))]
pub use fallback::encode_pcm;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_framing() {
        assert!(is_silk(b"\x02#!SILK_V3rest"));
        assert!(!is_silk(b"\x02#!SILK_V2rest"));
        assert!(!is_silk(b"short"));
    }

    #[test]
    fn wav_round_trip() {
        let pcm: Vec<i16> = (0..1600).map(|i| ((i * 37) % 3000 - 1500) as i16).collect();
        let wav = wav_from_pcm(&pcm);
        let (back, rate) = parse_wav(&wav).unwrap();
        assert_eq!(rate, SAMPLE_RATE);
        assert_eq!(back, pcm);
    }

    #[test]
    fn encodes_a_tone() {
        let pcm: Vec<i16> = (0..8000)
            .map(|i| ((i as f64 * 0.1).sin() * 12000.0) as i16)
            .collect();
        let encoded = encode_pcm(&pcm).unwrap();
        assert!(is_silk(&encoded));
        assert!(encoded.len() > 20);
        assert!(encoded.len() <= MAX_BYTES);
    }
}
