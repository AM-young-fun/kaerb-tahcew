//! A live probe: does the CGI number in the business header matter when the
//! request goes over the short link, or is the URL path the authority?
//!
//! The installed 4.x client's own `cgi-mapping` file lists a reqid per CGI name
//! (getloginqrcode -> 232), while this crate sends the older id (502) that the
//! reference uses - and 502 demonstrably works live. If the service dispatches
//! on the path, an arbitrary id must also work, which removes a whole class of
//! risk from every other CGI this crate sends.
//!
//! Free to run: requesting a challenge needs no login and touches no account.
//!
//! `cargo run --release --example cgi_dispatch_probe`

use anyhow::Result;
use wxproto::client::{Client, DeviceProfile};
use wxproto::wire;

fn report(cgi: u16, reply: &[u8]) {
    match wire::decode_qr(reply) {
        Ok(qr) => println!(
            "cgi={cgi:<4} -> a challenge: {} bytes of PNG, identifier {} bytes",
            qr.image.len(),
            qr.identifier.len()
        ),
        Err(e) => println!("cgi={cgi:<4} -> not a QR reply: {e:#}"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let device = DeviceProfile::generate()?;
    let client = Client::new(std::time::Duration::from_secs(15));
    let path = "/cgi-bin/micromsg-bin/getloginqrcode";

    // The id the reference uses, the id the installed client's own map gives for
    // this CGI name, and two ids that belong to something else entirely.
    for cgi in [502u16, 232, 999, 1] {
        let request = wire::qr_request(&device, "cgi-probe")?;
        match client.prelogin_probe(cgi, path, &request, &[]).await {
            Ok((reply, _cookie)) => report(cgi, &reply),
            Err(e) => println!("cgi={cgi:<4} -> transport error: {e:#}"),
        }
    }
    Ok(())
}
