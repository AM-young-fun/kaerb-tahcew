//! Two more live probes that need no login and touch no account:
//!
//! * `pushloginurl` (654) - the QR-less login path, sent with a fabricated
//!   session token. It is only a fallback in the API today, so this checks the
//!   path exists and the request parses before it ever matters.
//! * `secmanualauth` (252) - the credential exchange, sent with fabricated
//!   credentials. A business error here still proves the layout parses: the
//!   service has to read the auth block before it can decide to reject it.
//!
//! `cargo run --release --example login_probe`

use anyhow::{Context, Result};
use wxproto::client::{Client, DeviceProfile};
use wxproto::crypto::{random, Ecdh, Curve};
use wxproto::protobuf as p;
use wxproto::wire;

/// `prelogin_probe` hands back the *decrypted* payload, so this looks at it as a
/// protobuf message and tries to find a return code either shape.
fn describe(label: &str, plain: &[u8]) {
    println!("{label}: {} bytes of plaintext", plain.len());
    let Ok(fields) = p::decode(plain) else {
        println!("{label}: not a protobuf message");
        return;
    };
    println!(
        "{label}: top-level fields {:?}",
        fields.iter().map(|f| f.number).collect::<Vec<_>>()
    );
    if let Ok(code) = p::base_code(&fields) {
        println!("{label}: base return code {code}");
    }
    if let Ok(Some(v)) = p::optional(&fields, 1) {
        println!("{label}: field 1 = {v:?}");
    }
    if let Ok(Some(v)) = p::optional(&fields, 2) {
        println!("{label}: field 2 = {v:?}");
    }
    if let Ok(text) = std::str::from_utf8(plain) {
        if text.chars().all(|c| !c.is_control()) {
            println!("{label}: as text {text:?}");
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let device = DeviceProfile::generate()?;
    let client = Client::new(std::time::Duration::from_secs(20));

    // --- 252: secmanualauth with fabricated credentials ---------------------
    let account = Ecdh::generate_for(Curve::P224)?;
    let point = account.public()?;
    let request = wire::manual_auth(&device, "login-probe", &random::<40>()?, &random::<40>()?, &point, &[])?;
    match client
        .prelogin_probe(252, "/cgi-bin/micromsg-bin/secmanualauth", &request, &[])
        .await
    {
        Ok((reply, cookie)) => {
            println!("252 secmanualauth -> reply {} bytes, cookie {} bytes", reply.len(), cookie.len());
            describe("252", &reply);
        }
        Err(e) => println!("252 secmanualauth -> transport error: {e:#}"),
    }

    // --- 654: pushloginurl with a fabricated token --------------------------
    let token = p::message(&[
        p::bytes(1, &p::buffer(&random::<32>()?)),
        p::bytes(2, &p::buffer(&random::<16>()?)),
    ])?;
    let pem = wxproto::crypto::generate_rsa_1024_public_pem()?;
    let request = wire::push_login(&device, "probe-self", &token, &pem)?;
    match client
        .prelogin_probe(654, "/cgi-bin/micromsg-bin/pushloginurl", &request, &[])
        .await
        .context("pushloginurl")
    {
        Ok((reply, cookie)) => {
            println!("654 pushloginurl -> reply {} bytes, cookie {} bytes", reply.len(), cookie.len());
            describe("654", &reply);
            if let Ok((identifier, notify_key)) = wire::decode_push(&reply) {
                println!(
                    "654: decoded an identifier ({} bytes) and notify key ({} bytes) without any saved account",
                    identifier.len(),
                    notify_key.len()
                );
            }
        }
        Err(e) => println!("654 pushloginurl -> transport error: {e:#}"),
    }
    Ok(())
}
