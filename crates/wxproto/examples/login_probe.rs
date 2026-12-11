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
    // --- 22312: the LAN risk challenge, the one login-path request that has
    // never been touched live. A fabricated identifier is enough to prove the
    // path exists and that our field layout parses; the answer is meaningless.
    let identifier = random::<20>()?;
    let request = wire::lan_request(
        &device,
        &identifier,
        &[("192.168.1.10".to_string(), 8080)],
    )?;
    match client
        .prelogin_probe(
            22312,
            "/cgi-bin/micromsg-bin/extdeviceuploadlaninfo",
            &request,
            &[],
        )
        .await
    {
        Ok((reply, _)) => {
            println!("22312 extdeviceuploadlaninfo -> reply {} bytes", reply.len());
            describe("22312", &reply);
            match wire::decode_lan(&reply) {
                Ok(token) => println!("22312: decode_lan -> {token:?} (empty is right for a fabricated identifier)"),
                Err(e) => println!("22312: decode_lan FAILED: {e:#}"),
            }
        }
        Err(e) => println!("22312 extdeviceuploadlaninfo -> transport error: {e:#}"),
    }

    // --- 282: logout, sent with a fabricated account so the path is known
    // before a shutdown ever relies on it.
    let account = wxproto::client::AccountState {
        device: device.clone(),
        uin: 0x1122_3344,
        own_username: "probe-self".to_string(),
        cookie: Vec::new(),
        session_key: vec![0u8; 16],
        request_key: Vec::new(),
        response_key: Vec::new(),
        auto_auth_key: Vec::new(),
        key_info: Vec::new(),
        long_host: wxproto::DEFAULT_LONG_HOST.to_string(),
        short_host: wxproto::DEFAULT_SHORT_HOST.to_string(),
    };
    let request = wire::logout_request(&account)?;
    match client
        .prelogin_probe(282, "/cgi-bin/micromsg-bin/logout", &request, &[])
        .await
    {
        Ok((reply, _)) => {
            println!("282 logout -> reply {} bytes", reply.len());
            describe("282", &reply);
        }
        Err(e) => println!("282 logout -> transport error: {e:#}"),
    }

    // --- the authenticated CGIs, with a fabricated session ---------------
    //
    // A fabricated account cannot pass authorisation, but the service still
    // parses the request and answers *structurally*, which is how the live shape
    // of a reply can be read without a scan. Anything that decodes into our
    // expected fields here is one less surprise for the first real login.
    println!("\n--- authenticated CGIs with a fabricated session ---");
    let me = "wxid_probe_self".to_string();
    let sync = wire::sync_request(&[], "UnifiedPCLinux x86_64", 6)?;
    let contacts = wire::init_contacts_request(&me, 0, 0)?;
    let get_contact = wire::contact_request(&account, &["wxid_probe_friend".to_string()])?;
    let sync_contact = wire::contact_sync_request(&account, 0, 0, &[], &[])?;
    let room = wire::room_request(&account, "12345678@chatroom", 0)?;
    let heartbeat = wire::heartbeat_request(&account, &[])?;

    for (cgi, path, request) in [
        (138u16, "/cgi-bin/micromsg-bin/newsync", &sync),
        (851, "/cgi-bin/micromsg-bin/initcontact", &contacts),
        (182, "/cgi-bin/micromsg-bin/getcontact", &get_contact),
        (8674, "/cgi-bin/micromsg-bin/contactsync", &sync_contact),
        (551, "/cgi-bin/micromsg-bin/getchatroommemberdetail", &room),
        (518, "/cgi-bin/micromsg-bin/heartbeat", &heartbeat),
    ] {
        let label = path.rsplit('/').next().unwrap_or(path);
        match client.prelogin_probe_code(cgi, path, request, &[]).await {
            Ok((reply, code, mode)) => {
                let fields: Vec<u32> = p::decode(&reply)
                    .map(|f| f.iter().map(|f| f.number).collect())
                    .unwrap_or_default();
                println!("{cgi:>5} {label:<28} code={code} mode={mode} {} bytes, fields {fields:?}", reply.len());
            }
            Err(e) => {
                println!("{cgi:>5} {label:<28} error: {e:#}");
            }
        }
    }

    Ok(())
}
