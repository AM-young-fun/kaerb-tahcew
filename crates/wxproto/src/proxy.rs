//! Optional SOCKS5 egress.
//!
//! WeChat's login is sensitive about where it comes from, and a datacenter IP
//! (a PaaS container, for instance) is often refused at the credential
//! exchange. Routing every outbound TCP connection through a SOCKS5 proxy is
//! the cheapest way out: the protocol is unchanged, only the first hop differs.
//!
//! Configured once at startup from `WXAPI_PROXY` (or `ALL_PROXY`), e.g.
//!
//! ```text
//! WXAPI_PROXY=socks5://user:pass@host:1080
//! ```

use anyhow::{bail, ensure, Context, Result};
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5 {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

static PROXY: OnceLock<Option<Socks5>> = OnceLock::new();

/// Parse a proxy URL: `socks5://[user:pass@]host:port`, `socks5h://…`, or a bare
/// `host:port`. An empty string means "no proxy".
pub fn parse(url: &str) -> Result<Option<Socks5>> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(None);
    }
    let rest = url
        .strip_prefix("socks5://")
        .or_else(|| url.strip_prefix("socks5h://"))
        .or_else(|| url.strip_prefix("socks://"))
        .unwrap_or(url);
    let (credentials, address) = match rest.rsplit_once('@') {
        Some((credentials, address)) => (Some(credentials), address),
        None => (None, rest),
    };
    let (host, port) = address
        .rsplit_once(':')
        .context("proxy address must be host:port")?;
    ensure!(!host.is_empty(), "proxy host is empty");
    let port: u16 = port.parse().context("proxy port is not a number")?;
    ensure!(port != 0, "proxy port is zero");
    let (user, pass) = match credentials {
        Some(credentials) => {
            let (user, pass) = credentials
                .split_once(':')
                .context("proxy credentials must be user:pass")?;
            // Both forms are accepted: a password pasted raw, and one that was
            // percent-encoded for a URL. Decoding is what makes the second work.
            (Some(percent_decode(user)), Some(percent_decode(pass)))
        }
        None => (None, None),
    };
    Ok(Some(Socks5 {
        host: host.to_string(),
        port,
        user,
        pass,
    }))
}

/// Install the process-wide proxy. Later calls are ignored, like an env var.
pub fn configure(url: Option<&str>) -> Result<()> {
    let parsed = match url {
        Some(url) => parse(url)?,
        None => None,
    };
    let _ = PROXY.set(parsed);
    Ok(())
}

pub fn enabled() -> bool {
    PROXY.get().map(|p| p.is_some()).unwrap_or(false)
}

pub fn configured() -> Option<Socks5> {
    PROXY.get().cloned().flatten()
}

/// Connect to `host:port`, through the proxy when one is configured.
pub async fn connect(host: &str, port: u16) -> Result<TcpStream> {
    match configured() {
        Some(proxy) => connect_via(&proxy, host, port).await,
        None => {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .with_context(|| format!("resolve {host}"))?
                .collect();
            let mut last = None;
            for addr in addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = Some(anyhow::Error::from(e)),
                }
            }
            Err(last.unwrap_or_else(|| anyhow::anyhow!("no address for {host}:{port}")))
        }
    }
}

/// Resolve the proxy ourselves and try IPv4 first with a short deadline each:
/// a container without an IPv6 route would otherwise sit on the AAAA address
/// until the whole stage times out, which reads as "the proxy is down".
async fn open_proxy(proxy: &Socks5) -> Result<TcpStream> {
    let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((proxy.host.as_str(), proxy.port))
        .await
        .with_context(|| format!("resolve proxy {}:{}", proxy.host, proxy.port))?
        .collect();
    if addrs.is_empty() {
        bail!("proxy {}:{} resolved to no address", proxy.host, proxy.port);
    }
    addrs.sort_by_key(|addr| (addr.is_ipv6(), addr.to_string()));
    addrs.dedup();
    let mut last = None;
    for addr in addrs {
        match stage(
            &format!(
                "connect to proxy {addr} (is the proxy up, and is this host's IP allow-listed?)"
            ),
            15,
            TcpStream::connect(addr),
        )
        .await
        {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no proxy address to try")))
}

/// Every stage gets its own deadline and its own message, so "via proxy timed
/// out" can be told apart from "the proxy dropped us".
async fn stage<T, F>(what: &str, seconds: u64, future: F) -> Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout(std::time::Duration::from_secs(seconds), future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => {
            let detail = e.to_string();
            Err(anyhow::Error::from(e).context(format!("{what}: {detail}")))
        }
        Err(_) => bail!("{what} timed out after {seconds}s"),
    }
}

async fn connect_via(proxy: &Socks5, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = open_proxy(proxy).await?;
    stream.set_nodelay(true).ok();

    // Greeting: offer "no auth" and, when credentials exist, "username/password".
    let methods: &[u8] = if proxy.user.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stage("proxy greeting", 15, stream.write_all(&greeting)).await?;

    let mut reply = [0u8; 2];
    stage("proxy greeting reply", 15, stream.read_exact(&mut reply)).await?;
    ensure!(reply[0] == 0x05, "proxy is not SOCKS5");
    match reply[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = match (&proxy.user, &proxy.pass) {
                (Some(user), Some(pass)) => (user, pass),
                _ => bail!("proxy asked for a username and password, none configured"),
            };
            ensure!(user.len() <= 255 && pass.len() <= 255, "proxy credentials too long");
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stage("proxy auth", 15, stream.write_all(&auth)).await?;
            let mut answer = [0u8; 2];
            stage("proxy auth reply", 15, stream.read_exact(&mut answer)).await?;
            ensure!(answer[1] == 0x00, "proxy rejected the credentials");
        }
        0xff => bail!("proxy accepts none of the offered auth methods"),
        other => bail!("proxy chose an unsupported auth method {other}"),
    }

    // CONNECT with a domain name: the proxy does the DNS resolution, which is
    // what makes a residential proxy see the real WeChat host.
    ensure!(host.len() <= 255, "host name is too long for SOCKS5");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stage("proxy CONNECT", 15, stream.write_all(&request)).await?;

    let mut head = [0u8; 4];
    stage(
        &format!("proxy CONNECT reply for {host}:{port} (does the proxy allow this host and port?)"),
        30,
        stream.read_exact(&mut head),
    )
    .await?;
    ensure!(head[0] == 0x05, "proxy answered a malformed CONNECT");
    ensure!(head[1] == 0x00, "proxy refused CONNECT (code {})", head[1]);
    let skip = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0])
        }
        other => bail!("proxy used an unknown address type {other}"),
    };
    let mut tail = vec![0u8; skip + 2];
    stage("proxy CONNECT tail", 15, stream.read_exact(&mut tail)).await?;
    Ok(stream)
}

/// Undo `%XX` escapes; anything malformed is left as-is.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_parsed() {
        assert!(parse("").unwrap().is_none());
        let plain = parse("socks5://127.0.0.1:1080").unwrap().unwrap();
        assert_eq!(plain.host, "127.0.0.1");
        assert_eq!(plain.port, 1080);
        assert!(plain.user.is_none());

        let auth = parse("socks5://ann:s3cret@proxy.example:1081").unwrap().unwrap();
        assert_eq!(auth.user.as_deref(), Some("ann"));
        assert_eq!(auth.pass.as_deref(), Some("s3cret"));

        let bare = parse("proxy.example:1080").unwrap().unwrap();
        assert_eq!(bare.host, "proxy.example");

        // A password pasted already percent-encoded must still authenticate.
        let encoded = parse("socks5://ann:p%40ss%3Aword@proxy.example:1080")
            .unwrap()
            .unwrap();
        assert_eq!(encoded.user.as_deref(), Some("ann"));
        assert_eq!(encoded.pass.as_deref(), Some("p@ss:word"));

        assert!(parse("socks5://proxy.example").is_err());
        assert!(parse("socks5://ann@proxy.example:1080").is_err());
    }
}
