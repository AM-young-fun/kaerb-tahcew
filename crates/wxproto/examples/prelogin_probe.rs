//! Probe the live WeChat login service and report which business-envelope
//! layout authenticates. Cheap: one QR challenge, no approval needed.
//!
//! ```text
//! cargo run -p wxproto --example prelogin_probe
//! ```

use anyhow::Result;
use wxproto::business::{prelogin_packet, profile_for_region, split, Prelogin};
use wxproto::client::DeviceProfile;
use wxproto::crypto::{expand, gcm_open, hmac, sha256};
use wxproto::mmtls::{self, LongLink};
use wxproto::protobuf as p;
use wxproto::wire;

#[tokio::main]
async fn main() -> Result<()> {
    let timeout = std::time::Duration::from_secs(25);
    let mut session = LongLink::connect("long.weixin.qq.com", timeout).await?;
    println!(
        "MMTLS handshake OK: cert_region={} cert_version={}",
        session.certificate_region, session.certificate_version
    );
    let short = session.short.clone();
    let region = session.certificate_region;
    drop(session);

    let profile = profile_for_region(region)?;
    let device = DeviceProfile::generate()?;
    let request = wire::qr_request(&device, "probe")?;
    let prelogin = Prelogin::prepare(&request, &profile, &[])?;
    let packet = prelogin_packet(&prelogin, 502, profile.version, &[])?;
    let reply = mmtls::short_exchange(
        &short,
        "short.weixin.qq.com",
        "/cgi-bin/micromsg-bin/getloginqrcode",
        &packet,
        timeout,
    )
    .await?;
    println!("short link OK: {} plaintext bytes", reply.len());

    let envelope = split(&reply)?;
    {
        let parts = prelogin.parts();
        let fixture = serde_json::json!({
            "captured": "live getloginqrcode reply, iPhone-approved not required",
            "region": region,
            "reply": hex::encode(&envelope.payload),
            "local_private": hex::encode(&parts.local_private),
            "plain": hex::encode(&parts.plain),
            "encrypted_payload": hex::encode(&parts.encrypted_payload),
            "derived": hex::encode(&parts.derived),
        });
        let path = std::path::Path::new("crates/wxproto/fixtures/live-getloginqrcode.json");
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(path, serde_json::to_vec_pretty(&fixture)?)?;
        println!("wrote {}", path.display());
    }
    println!(
        "envelope: ret={} cgi={} enc={} comp={} pre_len={} cookie={:?} payload={} bytes",
        envelope.return_code,
        envelope.cgi,
        envelope.encryption,
        envelope.compression,
        envelope.pre_encryption_length,
        envelope.cookie,
        envelope.payload.len()
    );

    let f = p::decode(&envelope.payload)?;
    for field in &f {
        let preview = match &field.value {
            p::Value::Varint(v) => format!("varint {v}"),
            p::Value::Bytes(b) => format!("bytes {} {:02x?}", b.len(), &b[..b.len().min(12)]),
            other => format!("{other:?}"),
        };
        println!("  reply field {}: {}", field.number, preview);
    }

    // Rebuild the documented AAD/shared from the saved prelogin state.
    let parts = prelogin.debug_parts();
    println!(
        "local derived[24..] len={} plain len={} encrypted_payload len={}",
        parts.derived_tail.len(),
        parts.plain.len(),
        parts.encrypted_payload.len()
    );

    let key = p::decode(p::data(&f, 1)?)?;
    let point = p::data(&key, 2)?.to_vec();
    let credential = p::scalar(&f, 2)?;
    let ciphertext = p::data(&f, 3)?.to_vec();
    let shared = sha256(&parts.local_derive(&point)?);
    println!(
        "point len={} first={:02x} credential={} ciphertext len={} shared len={}",
        point.len(),
        point[0],
        credential,
        ciphertext.len(),
        shared.len()
    );

    let mut variants: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    let documented = sha256(
        &[
            parts.derived_tail.as_slice(),
            parts.plain.as_slice(),
            b"415",
            point.as_slice(),
            credential.to_string().as_bytes(),
        ]
        .concat(),
    );
    variants.push(("documented".into(), shared[..24].to_vec(), documented.clone()));
    variants.push((
        "no-credential".into(),
        shared[..24].to_vec(),
        sha256(
            &[
                parts.derived_tail.as_slice(),
                parts.plain.as_slice(),
                b"415",
                point.as_slice(),
            ]
            .concat(),
        ),
    ));
    variants.push((
        "empty-aad".into(),
        shared[..24].to_vec(),
        Vec::new(),
    ));
    variants.push((
        "derived-key".into(),
        parts.derived_key.clone(),
        documented.clone(),
    ));
    variants.push((
        "reversed-point-in-aad".into(),
        shared[..24].to_vec(),
        sha256(
            &[
                point.as_slice(),
                parts.plain.as_slice(),
                b"415",
                parts.derived_tail.as_slice(),
                credential.to_string().as_bytes(),
            ]
            .concat(),
        ),
    ));
    variants.push((
        "plain-then-tag".into(),
        shared[..24].to_vec(),
        sha256(&[parts.plain.as_slice(), b"415", point.as_slice()].concat()),
    ));

    let n = ciphertext.len();
    let splits = [
        ("tail-iv-tag", n - 28, n - 16, n - 16),
        ("head-iv", 0usize, 12usize, n - 16),
    ];
    for (name, key, aad) in &variants {
        for (split_name, _iv_start, _iv_end, _body_start) in splits {
            let (iv, body, tag) = if split_name == "tail-iv-tag" {
                (&ciphertext[ciphertext.len() - 28..ciphertext.len() - 16], &ciphertext[..ciphertext.len() - 28], &ciphertext[ciphertext.len() - 16..])
            } else {
                (&ciphertext[0..12], &ciphertext[12..ciphertext.len() - 16], &ciphertext[ciphertext.len() - 16..])
            };
            
            match gcm_open(key, iv, aad, body, tag) {
                Ok(plain) => println!(
                    "  MATCH aad={name} layout={split_name} -> {} bytes (first {:02x?})",
                    plain.len(),
                    &plain[..plain.len().min(12)]
                ),
                Err(e) => println!("  miss  aad={name} layout={split_name}: {e}"),
            }
        }
    }

    // Sanity: are we the ones holding a wrong HKDF input?
    let _ = expand(&hmac(b"security hdkf expand", &[0u8; 32])?, b"", 56)?;
    Ok(())
}
