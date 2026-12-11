//! Cryptographic primitives used by the WeChat native protocol.
//!
//! All of it is pure Rust (`RustCrypto` + `ring`-free ECDSA verification), so
//! the crate has no OpenSSL or platform TLS dependency and builds identically
//! on Linux, macOS and Windows.

use anyhow::{ensure, Result};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::io::{Read, Write};

/// Upper bound for compressed/decompressed bodies.
use crate::MAX_MESSAGE_BYTES;

/// Fill `N` bytes from the OS entropy source.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    use rand_core::RngCore;
    let mut out = [0u8; N];
    rand_core::OsRng
        .try_fill_bytes(&mut out)
        .map_err(|e| anyhow::anyhow!("os entropy: {e}"))?;
    Ok(out)
}

pub fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).to_vec()
}

pub fn md5(b: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    Md5::digest(b).into()
}

pub fn hmac(key: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid HMAC key"))?;
    mac.update(input);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// HKDF-Expand (RFC 5869) with SHA-256.
pub fn expand(secret: &[u8], info: &[u8], size: usize) -> Result<Vec<u8>> {
    ensure!(size > 0 && size <= 255 * 32, "invalid HKDF size");
    let mut out = Vec::with_capacity(size);
    let mut last: Vec<u8> = Vec::new();
    for counter in 1..=255u8 {
        last = hmac(secret, &[last.as_slice(), info, &[counter]].concat())?;
        out.extend_from_slice(&last);
        if out.len() >= size {
            break;
        }
    }
    out.truncate(size);
    Ok(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn deflate(plain: &[u8]) -> Result<Vec<u8>> {
    ensure!(plain.len() <= MAX_MESSAGE_BYTES, "plaintext too large");
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(plain)?;
    Ok(e.finish()?)
}

pub fn inflate(zipped: &[u8]) -> Result<Vec<u8>> {
    let mut d = ZlibDecoder::new(zipped);
    let mut out = Vec::new();
    d.by_ref()
        .take((MAX_MESSAGE_BYTES + 1) as u64)
        .read_to_end(&mut out)?;
    ensure!(out.len() <= MAX_MESSAGE_BYTES, "decompression limit exceeded");
    Ok(out)
}

/// AES-GCM seal with a 16- or 24-byte key; returns `(ciphertext, tag)`.
pub fn gcm_seal(key: &[u8], iv: &[u8], aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, [u8; 16])> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, AesGcm};
    type Aes192Gcm = AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;
    ensure!(iv.len() == 12, "invalid GCM nonce");
    match key.len() {
        16 => {
            let c = Aes128Gcm::new_from_slice(key)?;
            let out = c
                .encrypt(iv.into(), Payload { msg: plain, aad })
                .map_err(|_| anyhow::anyhow!("gcm seal failed"))?;
            split_tag(out)
        }
        24 => {
            let c = Aes192Gcm::new_from_slice(key)?;
            let out = c
                .encrypt(iv.into(), Payload { msg: plain, aad })
                .map_err(|_| anyhow::anyhow!("gcm seal failed"))?;
            split_tag(out)
        }
        n => anyhow::bail!("unsupported GCM key width {n}"),
    }
}

fn split_tag(mut out: Vec<u8>) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(out.len() >= 16, "short GCM output");
    let tag: [u8; 16] = out.split_off(out.len() - 16).try_into().unwrap();
    Ok((out, tag))
}

pub fn gcm_open(key: &[u8], iv: &[u8], aad: &[u8], encrypted: &[u8], tag: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, AesGcm};
    type Aes192Gcm = AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;
    ensure!(iv.len() == 12 && tag.len() == 16, "invalid GCM parameters");
    let mut joined = encrypted.to_vec();
    joined.extend_from_slice(tag);
    let open = |out: std::result::Result<Vec<u8>, aes_gcm::Error>| {
        out.map_err(|_| anyhow::anyhow!("gcm authentication failed"))
    };
    match key.len() {
        16 => open(Aes128Gcm::new_from_slice(key)?.decrypt(iv.into(), Payload { msg: &joined, aad })),
        24 => open(Aes192Gcm::new_from_slice(key)?.decrypt(iv.into(), Payload { msg: &joined, aad })),
        n => anyhow::bail!("unsupported GCM key width {n}"),
    }
}

/// Compress and seal with AES-192-GCM; wire form is `body || iv || tag`.
pub fn envelope_seal(plain: &[u8], key: &[u8], aad: &[u8], iv: [u8; 12]) -> Result<Vec<u8>> {
    ensure!(key.len() == 24, "expected AES-192 key");
    let (body, tag) = gcm_seal(key, &iv, aad, &deflate(plain)?)?;
    Ok([body, iv.to_vec(), tag.to_vec()].concat())
}

/// Open and decompress an [`envelope_seal`] body.
pub fn envelope_open(input: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    ensure!(input.len() >= 29, "encrypted envelope too short");
    let n = input.len();
    let zipped = gcm_open(
        key,
        &input[n - 28..n - 16],
        aad,
        &input[..n - 28],
        &input[n - 16..],
    )?;
    inflate(&zipped)
}

fn normalized_cbc_key(key: &[u8]) -> Result<[u8; 16]> {
    ensure!(!key.is_empty() && key.len() <= 4096, "invalid origin key");
    let mut out = [0u8; 16];
    let n = key.len().min(16);
    out[..n].copy_from_slice(&key[..n]);
    Ok(out)
}

/// AES-128-CBC with PKCS#7, key zero-padded to 16 bytes and reused as the IV.
pub fn cbc_encrypt(plain: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    let k = normalized_cbc_key(key)?;
    let mut buf = plain.to_vec();
    let n = buf.len();
    buf.resize(n + 16, 0);
    let out = cbc::Encryptor::<aes::Aes128>::new(&k.into(), &k.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, n)
        .map_err(|_| anyhow::anyhow!("cbc padding failed"))?
        .to_vec();
    Ok(out)
}

pub fn cbc_decrypt(ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    ensure!(
        !ciphertext.is_empty() && ciphertext.len() % 16 == 0,
        "invalid CBC ciphertext length"
    );
    let k = normalized_cbc_key(key)?;
    let mut buf = ciphertext.to_vec();
    let out = cbc::Decryptor::<aes::Aes128>::new(&k.into(), &k.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| anyhow::anyhow!("cbc unpad failed"))?;
    Ok(out.to_vec())
}

/// AES-128-ECB with PKCS#7 — used by the CDN media path.
pub fn aes_128_ecb_encrypt(key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyInit};
    ensure!(key.len() == 16, "invalid CDN key width");
    let mut buf = plain.to_vec();
    let n = buf.len();
    buf.resize(n + 16, 0);
    Ok(aes::Aes128::new_from_slice(key)?
        .encrypt_padded_mut::<Pkcs7>(&mut buf, n)
        .map_err(|_| anyhow::anyhow!("ecb padding failed"))?
        .to_vec())
}

pub fn aes_128_ecb_decrypt(key: &[u8], encrypted: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyInit};
    ensure!(
        key.len() == 16 && !encrypted.is_empty() && encrypted.len() % 16 == 0,
        "invalid CDN ciphertext"
    );
    let mut buf = encrypted.to_vec();
    Ok(aes::Aes128::new_from_slice(key)?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| anyhow::anyhow!("ecb unpad failed"))?
        .to_vec())
}

/// WeChat's header `checkSum`: MD5 over `len || md5(uin)`, folded Adler-style.
pub fn header_checksum(uin: u32, payload: &[u8]) -> u32 {
    let mut input = (payload.len() as u32).to_be_bytes().to_vec();
    input.extend(md5(&uin.to_be_bytes()));
    let prefix = md5(&input);
    let (mut a, mut b) = (1u32, 0u32);
    for byte in prefix.iter().chain(payload) {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 — MMTLS key agreement.
    P256,
    /// NIST P-224 — account authentication key agreement.
    P224,
}

#[derive(Clone)]
enum EcdhKey {
    P256(Box<p256::SecretKey>),
    P224(Box<p224::SecretKey>),
}

/// An ECDH key pair that can both publish its SEC1 point and derive the
/// fixed-width shared `x` coordinate.
#[derive(Clone)]
pub struct Ecdh {
    key: EcdhKey,
}

impl Ecdh {
    pub fn generate_for(curve: Curve) -> Result<Self> {
        let mut rng = rand_core::OsRng;
        Ok(Self {
            key: match curve {
                Curve::P256 => EcdhKey::P256(Box::new(p256::SecretKey::random(&mut rng))),
                Curve::P224 => EcdhKey::P224(Box::new(p224::SecretKey::random(&mut rng))),
            },
        })
    }

    pub fn from_private_for(curve: Curve, private: &[u8]) -> Result<Self> {
        Ok(Self {
            key: match curve {
                Curve::P256 => EcdhKey::P256(Box::new(p256::SecretKey::from_slice(private)?)),
                Curve::P224 => EcdhKey::P224(Box::new(p224::SecretKey::from_slice(private)?)),
            },
        })
    }

    /// Uncompressed SEC1 point (`0x04 || x || y`).
    pub fn public(&self) -> Result<Vec<u8>> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        Ok(match &self.key {
            EcdhKey::P256(k) => k.public_key().to_encoded_point(false).as_bytes().to_vec(),
            EcdhKey::P224(k) => k.public_key().to_encoded_point(false).as_bytes().to_vec(),
        })
    }

    /// The private scalar (32 bytes for P-256, 28 for P-224).
    pub fn private(&self) -> Vec<u8> {
        match &self.key {
            EcdhKey::P256(k) => k.to_bytes().to_vec(),
            EcdhKey::P224(k) => k.to_bytes().to_vec(),
        }
    }

    /// Shared secret `x` coordinate, full field width (32 or 28 bytes).
    pub fn derive(&self, point: &[u8]) -> Result<Vec<u8>> {
        Ok(match &self.key {
            EcdhKey::P256(k) => {
                let peer = p256::PublicKey::from_sec1_bytes(point)?;
                let shared = p256::ecdh::diffie_hellman(k.to_nonzero_scalar(), peer.as_affine());
                shared.raw_secret_bytes().to_vec()
            }
            EcdhKey::P224(k) => {
                let peer = p224::PublicKey::from_sec1_bytes(point)?;
                let shared = p224::ecdh::diffie_hellman(k.to_nonzero_scalar(), peer.as_affine());
                shared.raw_secret_bytes().to_vec()
            }
        })
    }
}

/// Verify an ASN.1 DER ECDSA-SHA256 signature against a pinned P-256 SPKI PEM.
pub fn verify_ecdsa_p256_pem(pem: &str, data: &[u8], signature: &[u8]) -> Result<()> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_pem(pem)?;
    let sig = Signature::from_der(signature)?;
    key.verify(data, &sig)
        .map_err(|_| anyhow::anyhow!("ECDSA verification failed"))
}

/// Generate a throwaway RSA-1024 key and return its **public** key as a PEM
/// document, which is what the login CGIs embed.
pub fn generate_rsa_1024_public_pem() -> Result<Vec<u8>> {
    use rsa::pkcs8::EncodePublicKey;
    let mut rng = rand_core::OsRng;
    let key = rsa::RsaPrivateKey::new(&mut rng, 1024)?.to_public_key();
    Ok(key.to_public_key_pem(rsa::pkcs8::LineEnding::LF)?.into_bytes())
}

/// RSA PKCS#1 v1.5 encryption with a raw modulus/exponent pair.
pub fn rsa_pkcs1v15_encrypt(modulus: &[u8], exponent: u32, plain: &[u8]) -> Result<Vec<u8>> {
    let n = rsa::BigUint::from_bytes_be(modulus);
    let e = rsa::BigUint::from(exponent);
    let key = rsa::RsaPublicKey::new(n, e)?;
    let mut rng = rand_core::OsRng;
    Ok(key.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, plain)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case_1() {
        let prk = hex::decode("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
            .unwrap();
        let okm = expand(&prk, &hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap(), 42).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn header_checksum_vectors() {
        for (uin, payload, expected) in [
            (0u32, vec![], 0x4e970913u32),
            (1, b"a".to_vec(), 0x39d20759),
            (0x12345678, b"abc".to_vec(), 0x69430a30),
            (u32::MAX, (0..=255).collect(), 0xf74e868e),
        ] {
            assert_eq!(header_checksum(uin, &payload), expected);
        }
    }

    #[test]
    fn cbc_round_trip_and_short_key_padding() {
        for key in [&b"0123456789abcdef"[..], &b"short"[..], &[0u8; 24][..]] {
            let ct = cbc_encrypt(b"hello wechat", key).unwrap();
            assert_eq!(ct.len() % 16, 0);
            assert_eq!(cbc_decrypt(&ct, key).unwrap(), b"hello wechat");
        }
    }

    #[test]
    fn envelope_round_trip_and_tamper() {
        let key: Vec<u8> = (0..24).collect();
        let iv: [u8; 12] = std::array::from_fn(|i| i as u8 + 1);
        let sealed = envelope_seal(b"body", &key, b"aad", iv).unwrap();
        assert_eq!(envelope_open(&sealed, &key, b"aad").unwrap(), b"body");
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(envelope_open(&bad, &key, b"aad").is_err());
        assert!(envelope_open(&sealed, &key, b"other").is_err());
    }

    #[test]
    fn ecdh_agrees_on_both_curves() {
        for curve in [Curve::P256, Curve::P224] {
            let a = Ecdh::generate_for(curve).unwrap();
            let b = Ecdh::generate_for(curve).unwrap();
            let (pa, pb) = (a.public().unwrap(), b.public().unwrap());
            assert_eq!(pa.len(), pb.len());
            assert_eq!(pa[0], 4);
            assert_eq!(a.derive(&pb).unwrap(), b.derive(&pa).unwrap());
            let width = if curve == Curve::P256 { 32 } else { 28 };
            assert_eq!(a.derive(&pb).unwrap().len(), width);
        }
    }

    #[test]
    fn gcm_widths() {
        let iv = [7u8; 12];
        for w in [16usize, 24] {
            let key = vec![3u8; w];
            let (ct, tag) = gcm_seal(&key, &iv, b"a", b"payload").unwrap();
            assert_eq!(gcm_open(&key, &iv, b"a", &ct, &tag).unwrap(), b"payload");
            assert!(gcm_open(&key, &iv, b"b", &ct, &tag).is_err());
        }
    }
}
