use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::profile::{ProxyKind, ProxySettings};

/// Parsed proxy URI components returned by `parse_proxy_uri`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyUri {
    pub kind: Option<ProxyKind>,
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Parses common proxy string formats so users can paste them directly into Rustop:
/// - `socks5://user:pass@1.2.3.4:1080` / `socks5h://host:1080`
/// - `socks4://host:1080` / `socks4a://host:1080`
/// - `http://user:pass@proxy.local:8080` / `https://user:pass@proxy.local:8443`
/// - `host:port:user:pass` (popular proxy-provider format)
/// - `host:port` or `[::1]:1080`
pub fn parse_proxy_uri(input: &str) -> Option<ParsedProxyUri> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Scheme-prefixed URI: `scheme://[user[:pass]@]host[:port][/...]`
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let kind = match scheme.trim().to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" | "socks" => ProxyKind::Socks5,
            "socks4" | "socks4a" => ProxyKind::Socks4,
            "http" => ProxyKind::Http,
            "https" => ProxyKind::Https,
            _ => return None,
        };
        // Strip trailing path/query if someone pasted a URL with `/`
        let authority = rest.split('/').next().unwrap_or(rest).trim();
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((usr, pw)) => (Some(percent_decode(usr)), Some(percent_decode(pw))),
                None => (Some(percent_decode(u)), None),
            },
            None => (None, None),
        };
        let (host, port) = split_host_opt_port(hostport)?;
        return Some(ParsedProxyUri {
            kind: Some(kind),
            host,
            port: port.or_else(|| Some(kind.default_port())),
            username,
            password,
        });
    }

    // 2. Bare `user[:pass]@host[:port]` (without scheme)
    if let Some((userinfo, hostport)) = trimmed.rsplit_once('@')
        && !userinfo.is_empty()
        && let Some((host, port)) = split_host_opt_port(hostport)
    {
        let (username, password) = match userinfo.split_once(':') {
            Some((usr, pw)) => (Some(percent_decode(usr)), Some(percent_decode(pw))),
            None => (Some(percent_decode(userinfo)), None),
        };
        return Some(ParsedProxyUri {
            kind: None,
            host,
            port,
            username,
            password,
        });
    }

    // 3. Provider 4-part format: `host:port:user:pass` (only when not bracketed IPv6)
    if !trimmed.starts_with('[') {
        let parts: Vec<&str> = trimmed.splitn(4, ':').collect();
        if parts.len() == 4
            && !parts[0].trim().is_empty()
            && let Ok(port) = parts[1].trim().parse::<u16>()
        {
            return Some(ParsedProxyUri {
                kind: None,
                host: parts[0].trim().to_owned(),
                port: Some(port),
                username: Some(parts[2].to_owned()),
                password: Some(parts[3].to_owned()),
            });
        }
    }

    // 4. Plain `host:port` or `[::1]:port`
    let (host, port) = split_host_opt_port(trimmed)?;
    Some(ParsedProxyUri {
        kind: None,
        host,
        port,
        username: None,
        password: None,
    })
}

fn split_host_opt_port(s: &str) -> Option<(String, Option<u16>)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.trim().parse::<u16>().ok());
        return Some((host.to_owned(), port));
    }
    if s.matches(':').count() == 1
        && let Some((h, p)) = s.rsplit_once(':')
        && let Ok(port) = p.trim().parse::<u16>()
    {
        let h = h.trim();
        if h.is_empty() {
            return None;
        }
        return Some((h.to_owned(), Some(port)));
    }
    Some((s.to_owned(), None))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unified async stream produced after a successful SOCKS4/4a, SOCKS5, HTTP, or HTTPS proxy handshake.
pub enum ProxyStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Opens a proxied stream to `(target_host, target_port)` through the configured
/// SOCKS5, SOCKS4/4a, HTTP CONNECT, or HTTPS CONNECT proxy.
pub async fn connect_via_proxy(
    proxy: &ProxySettings,
    proxy_password: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<ProxyStream> {
    let (proxy_host, proxy_port) = proxy.resolved_host_port();
    let (effective_user, effective_pass): (String, String) = {
        let mut copy = proxy.clone();
        let inline_pw = copy.normalize_inline_host();
        let u = if !proxy.username.trim().is_empty() {
            proxy.username.trim().to_owned()
        } else {
            copy.username.trim().to_owned()
        };
        let p = if !proxy_password.is_empty() {
            proxy_password.to_owned()
        } else {
            inline_pw.unwrap_or_default()
        };
        (u, p)
    };
    if proxy_host.is_empty() {
        bail!("Proxy server address is empty.");
    }
    if proxy_port == 0 {
        bail!("Proxy port must be between 1 and 65535.");
    }

    tokio::time::timeout(timeout, async {
        let mut tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
            .await
            .with_context(|| {
                format!(
                    "Could not connect to {} proxy at {proxy_host}:{proxy_port}",
                    proxy.kind.short_label()
                )
            })?;
        let _ = tcp.set_nodelay(true);

        match proxy.kind {
            ProxyKind::None => Ok(ProxyStream::Plain(tcp)),
            ProxyKind::Socks5 => {
                socks5_handshake(
                    &mut tcp,
                    effective_user.as_str(),
                    effective_pass.as_str(),
                    target_host,
                    target_port,
                )
                .await?;
                Ok(ProxyStream::Plain(tcp))
            }
            ProxyKind::Socks4 => {
                socks4_handshake(&mut tcp, effective_user.as_str(), target_host, target_port)
                    .await?;
                Ok(ProxyStream::Plain(tcp))
            }
            ProxyKind::Http => {
                http_connect_handshake(
                    &mut tcp,
                    effective_user.as_str(),
                    effective_pass.as_str(),
                    target_host,
                    target_port,
                )
                .await?;
                Ok(ProxyStream::Plain(tcp))
            }
            ProxyKind::Https => {
                let tls_cfg = build_https_proxy_tls_config(proxy.accept_invalid_cert)?;
                let server_name = ServerName::try_from(proxy_host.clone())
                    .map_err(|_| anyhow!("Invalid HTTPS proxy hostname/IP: '{proxy_host}'"))?;
                let connector = TlsConnector::from(Arc::new(tls_cfg));
                let mut tls_stream =
                    connector.connect(server_name, tcp).await.with_context(|| {
                        format!("TLS handshake with HTTPS proxy {proxy_host}:{proxy_port} failed")
                    })?;
                http_connect_handshake(
                    &mut tls_stream,
                    effective_user.as_str(),
                    effective_pass.as_str(),
                    target_host,
                    target_port,
                )
                .await?;
                Ok(ProxyStream::Tls(Box::new(tls_stream)))
            }
        }
    })
    .await
    .map_err(|_| {
        anyhow!(
            "Timed out after {}s connecting via {} proxy {proxy_host}:{proxy_port}",
            timeout.as_secs(),
            proxy.kind.short_label()
        )
    })?
}

/// Probes reachability & end-to-end RTT through the configured proxy.
/// If `target_host` is non-empty, tests a full proxied tunnel to `target_host:target_port`;
/// otherwise verifies TCP/TLS reachability to the proxy server itself.
pub async fn probe_proxy_latency(
    proxy: &ProxySettings,
    proxy_password: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(Duration, bool)> {
    let start = Instant::now();
    let target = target_host.trim();
    if target.is_empty() {
        let (ph, pp) = proxy.resolved_host_port();
        if ph.is_empty() {
            bail!("Enter a proxy server address first.");
        }
        tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect((ph.as_str(), pp))
                .await
                .with_context(|| format!("Cannot reach proxy {ph}:{pp}"))?;
            if proxy.kind == ProxyKind::Https {
                let tls_cfg = build_https_proxy_tls_config(proxy.accept_invalid_cert)?;
                let server_name = ServerName::try_from(ph.clone())
                    .map_err(|_| anyhow!("Invalid HTTPS proxy host: '{ph}'"))?;
                let _tls = TlsConnector::from(Arc::new(tls_cfg))
                    .connect(server_name, tcp)
                    .await
                    .with_context(|| format!("TLS handshake with HTTPS proxy {ph}:{pp} failed"))?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow!("Proxy timed out after {}s", timeout.as_secs()))??;
        Ok((start.elapsed(), false))
    } else {
        let mut stream =
            connect_via_proxy(proxy, proxy_password, target, target_port, timeout).await?;
        let _ = stream.shutdown().await;
        Ok((start.elapsed(), true))
    }
}

/// Local loopback tunnel (`127.0.0.1:<ephemeral_port>`) that bridges IronRDP's TCP socket
/// seamlessly over any SOCKS5, SOCKS4/4a, HTTP, or HTTPS proxy while preserving the real
/// remote target hostname for TLS/Certificate TOFU pinning.
///
/// Automatically shuts down and closes its listener as soon as it is dropped.
pub struct LocalProxyTunnel {
    local_addr: SocketAddr,
    last_error: Arc<Mutex<Option<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LocalProxyTunnel {
    pub fn start(
        rt_handle: &tokio::runtime::Handle,
        proxy: ProxySettings,
        proxy_password: String,
        target_host: String,
        target_port: u16,
        timeout: Duration,
    ) -> Result<Self> {
        let std_listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .context("failed to bind local loopback proxy tunnel")?;
        std_listener
            .set_nonblocking(true)
            .context("failed to set loopback tunnel non-blocking")?;
        let local_addr = std_listener.local_addr()?;

        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let err_slot = Arc::clone(&last_error);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let _enter = rt_handle.enter();
        let listener = TcpListener::from_std(std_listener)
            .context("failed to register loopback tunnel on Tokio runtime")?;

        info!(
            %local_addr,
            proxy_kind = %proxy.kind.short_label(),
            proxy_endpoint = %proxy.display_endpoint(),
            target = %format!("{target_host}:{target_port}"),
            "Started local loopback proxy tunnel"
        );

        rt_handle.spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!(%local_addr, "Local proxy tunnel shutting down");
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut local_stream, _peer)) = accepted else {
                            break;
                        };
                        let _ = local_stream.set_nodelay(true);
                        let p = proxy.clone();
                        let pw = proxy_password.clone();
                        let th = target_host.clone();
                        let err_out = Arc::clone(&err_slot);

                        tokio::spawn(async move {
                            match connect_via_proxy(&p, &pw, &th, target_port, timeout).await {
                                Ok(mut upstream) => {
                                    if let Ok(mut g) = err_out.lock() {
                                        *g = None;
                                    }
                                    let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut upstream).await;
                                }
                                Err(err) => {
                                    let msg = format!("{err:#}");
                                    warn!(error = %msg, "Proxy tunnel dial failed");
                                    if let Ok(mut g) = err_out.lock() {
                                        *g = Some(msg);
                                    }
                                    let _ = local_stream.shutdown().await;
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            last_error,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn error_slot(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.last_error)
    }
}

impl Drop for LocalProxyTunnel {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── SOCKS5 (RFC 1928 + RFC 1929) ─────────────────────────────────────────────

async fn socks5_handshake(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let has_auth = !username.is_empty() || !password.is_empty();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .context("SOCKS5 proxy closed connection during greeting")?;
    if method_resp[0] != 0x05 {
        bail!(
            "Unexpected SOCKS5 protocol version 0x{:02x} from proxy",
            method_resp[0]
        );
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let u_bytes = username.as_bytes();
            let p_bytes = password.as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                bail!("SOCKS5 username/password exceeds 255-byte protocol limit.");
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(0x01); // RFC 1929 subnegotiation version
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .context("SOCKS5 proxy closed connection during authentication")?;
            if auth_resp[1] != 0x00 {
                bail!("SOCKS5 proxy authentication failed (check proxy username and password).");
            }
        }
        0xFF => {
            bail!(
                "SOCKS5 proxy rejected authentication methods (proxy credentials may be required)."
            );
        }
        other => {
            bail!("SOCKS5 proxy requested unsupported auth method 0x{other:02x}.");
        }
    }

    // Build CONNECT request (uses remote DNS ATYP=0x03 for domain names to avoid DNS leaks!)
    let mut req = Vec::with_capacity(6 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let h_bytes = target_host.as_bytes();
        if h_bytes.is_empty() || h_bytes.len() > 255 {
            bail!("Invalid target hostname length for SOCKS5: '{target_host}'");
        }
        req.push(0x03);
        req.push(h_bytes.len() as u8);
        req.extend_from_slice(h_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .context("SOCKS5 proxy closed connection during CONNECT reply")?;
    if hdr[0] != 0x05 {
        bail!("Invalid SOCKS5 CONNECT reply version 0x{:02x}", hdr[0]);
    }
    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "General SOCKS server failure",
            0x02 => "Connection not allowed by proxy ruleset",
            0x03 => "Network unreachable",
            0x04 => "Host unreachable",
            0x05 => "Connection refused by target host",
            0x06 => "TTL expired",
            0x07 => "Command not supported by proxy",
            0x08 => "Address type not supported by proxy",
            _ => "Unknown SOCKS5 error",
        };
        bail!(
            "SOCKS5 proxy could not reach {target_host}:{target_port}: {reason} (0x{:02x})",
            hdr[1]
        );
    }

    // Drain BND.ADDR + BND.PORT cleanly so zero stray bytes leak into the RDP handshake
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut skip = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => bail!("SOCKS5 proxy returned unknown address type 0x{other:02x}"),
    }

    Ok(())
}

// ── SOCKS4 / SOCKS4a ─────────────────────────────────────────────────────────

async fn socks4_handshake(
    stream: &mut TcpStream,
    userid: &str,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let mut req = Vec::with_capacity(12 + userid.len() + target_host.len());
    req.push(0x04); // VN = 4
    req.push(0x01); // CD = 1 (CONNECT)
    req.extend_from_slice(&target_port.to_be_bytes());

    let mut append_domain = false;
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => req.extend_from_slice(&v4.octets()),
        Ok(IpAddr::V6(_)) => {
            bail!(
                "SOCKS4/4a does not support IPv6 targets — use SOCKS5 or HTTP/HTTPS proxy instead."
            );
        }
        Err(_) => {
            // SOCKS4a remote DNS marker IP: 0.0.0.1
            req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            append_domain = true;
        }
    }

    req.extend_from_slice(userid.as_bytes());
    req.push(0x00);
    if append_domain {
        req.extend_from_slice(target_host.as_bytes());
        req.push(0x00);
    }

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut resp = [0u8; 8];
    stream
        .read_exact(&mut resp)
        .await
        .context("SOCKS4 proxy closed connection during reply")?;
    if resp[1] != 0x5A {
        let reason = match resp[1] {
            0x5B => "Request rejected or failed",
            0x5C => "Proxy could not contact identd",
            0x5D => "Proxy UserID mismatch",
            _ => "Unknown SOCKS4 error",
        };
        bail!(
            "SOCKS4 proxy rejected {target_host}:{target_port}: {reason} (0x{:02x})",
            resp[1]
        );
    }
    Ok(())
}

// ── HTTP / HTTPS CONNECT (RFC 9110) ──────────────────────────────────────────

async fn http_connect_handshake<S>(
    stream: &mut S,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if !username.is_empty() || !password.is_empty() {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{username}:{password}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read response headers byte-by-byte until `\r\n\r\n` so zero binary RDP bytes are over-read
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .context("Proxy closed connection before completing HTTP CONNECT response")?;
        if n == 0 {
            bail!("Proxy closed connection before sending HTTP CONNECT response.");
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") || header_buf.ends_with(b"\n\n") {
            break;
        }
        if header_buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP proxy response header exceeded 16 KB limit.");
        }
    }

    let header_text = String::from_utf8_lossy(&header_buf);
    let status_line = header_text.lines().next().unwrap_or("").trim();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("Malformed HTTP proxy response: '{status_line}'"))?;

    if (200..300).contains(&code) {
        return Ok(());
    }
    if code == 407 {
        bail!("HTTP proxy authentication required (407) — check your proxy username and password.");
    }
    if code == 403 {
        bail!("HTTP proxy denied CONNECT to {authority} (403 Forbidden — port may be blocked).");
    }
    bail!("HTTP proxy rejected CONNECT to {authority}: {status_line}");
}

// ── HTTPS Proxy TLS Config (rustls-ring + OS native roots) ───────────────────

#[derive(Debug)]
struct AcceptInvalidProxyCertVerifier;

impl ServerCertVerifier for AcceptInvalidProxyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn build_https_proxy_tls_config(accept_invalid_cert: bool) -> Result<rustls::ClientConfig> {
    #[allow(deprecated)]
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    if accept_invalid_cert {
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS versions for HTTPS proxy")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptInvalidProxyCertVerifier))
            .with_no_client_auth();
        return Ok(cfg);
    }

    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        bail!("Could not load OS root certificates for HTTPS proxy verification.");
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions for HTTPS proxy")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_common_proxy_uri_formats() {
        let p1 = parse_proxy_uri("socks5://alice:s3cr%40t@127.0.0.1:1080").unwrap();
        assert_eq!(p1.kind, Some(ProxyKind::Socks5));
        assert_eq!(p1.host, "127.0.0.1");
        assert_eq!(p1.port, Some(1080));
        assert_eq!(p1.username.as_deref(), Some("alice"));
        assert_eq!(p1.password.as_deref(), Some("s3cr@t"));

        let p2 = parse_proxy_uri("socks5h://proxy.lab.local").unwrap();
        assert_eq!(p2.kind, Some(ProxyKind::Socks5));
        assert_eq!(p2.host, "proxy.lab.local");
        assert_eq!(p2.port, Some(1080));

        let p3 = parse_proxy_uri("https://corp.proxy:8443/").unwrap();
        assert_eq!(p3.kind, Some(ProxyKind::Https));
        assert_eq!(p3.host, "corp.proxy");
        assert_eq!(p3.port, Some(8443));

        let p4 = parse_proxy_uri("socks4a://10.0.0.2:1081").unwrap();
        assert_eq!(p4.kind, Some(ProxyKind::Socks4));
        assert_eq!(p4.host, "10.0.0.2");
        assert_eq!(p4.port, Some(1081));

        let p5 = parse_proxy_uri("198.51.100.7:8080:myuser:mypass").unwrap();
        assert_eq!(p5.kind, None);
        assert_eq!(p5.host, "198.51.100.7");
        assert_eq!(p5.port, Some(8080));
        assert_eq!(p5.username.as_deref(), Some("myuser"));
        assert_eq!(p5.password.as_deref(), Some("mypass"));

        let p6 = parse_proxy_uri("[::1]:1080").unwrap();
        assert_eq!(p6.host, "::1");
        assert_eq!(p6.port, Some(1080));
    }

    #[test]
    fn proxy_protocol_handshakes_and_error_handling() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Simple echo target server
            let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo_listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = echo_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf).await {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    });
                }
            });

            // 1. SOCKS5 with RFC 1929 auth (wrong password -> error, right password -> echo)
            let s5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let s5_addr = s5_listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut c, _)) = s5_listener.accept().await {
                    tokio::spawn(async move {
                        let mut g = [0u8; 2];
                        if c.read_exact(&mut g).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(g[1])];
                        if c.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if !methods.contains(&0x02) {
                            let _ = c.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        let _ = c.write_all(&[0x05, 0x02]).await;
                        let mut ah = [0u8; 2];
                        if c.read_exact(&mut ah).await.is_err() {
                            return;
                        }
                        let mut u = vec![0u8; usize::from(ah[1])];
                        let _ = c.read_exact(&mut u).await;
                        let mut pl = [0u8; 1];
                        let _ = c.read_exact(&mut pl).await;
                        let mut p = vec![0u8; usize::from(pl[0])];
                        let _ = c.read_exact(&mut p).await;
                        if u != b"alice" || p != b"secret" {
                            let _ = c.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        let _ = c.write_all(&[0x01, 0x00]).await;
                        let mut req = [0u8; 4];
                        if c.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let target = match req[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                let _ = c.read_exact(&mut ip).await;
                                let mut pb = [0u8; 2];
                                let _ = c.read_exact(&mut pb).await;
                                format!(
                                    "{}:{}",
                                    Ipv4Addr::from(ip),
                                    u16::from_be_bytes(pb)
                                )
                            }
                            0x03 => {
                                let mut dl = [0u8; 1];
                                let _ = c.read_exact(&mut dl).await;
                                let mut host = vec![0u8; usize::from(dl[0])];
                                let _ = c.read_exact(&mut host).await;
                                let mut pb = [0u8; 2];
                                let _ = c.read_exact(&mut pb).await;
                                format!(
                                    "{}:{}",
                                    String::from_utf8_lossy(&host),
                                    u16::from_be_bytes(pb)
                                )
                            }
                            _ => return,
                        };
                        let mut up = TcpStream::connect(&target).await.unwrap();
                        let _ = c
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                    });
                }
            });

            let s5_cfg = ProxySettings {
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: s5_addr.port(),
                username: "alice".into(),
                accept_invalid_cert: false,
            };
            let bad = connect_via_proxy(
                &s5_cfg,
                "wrong",
                "localhost",
                echo_addr.port(),
                Duration::from_secs(5),
            )
            .await;
            let bad_err = format!("{:#}", bad.err().expect("bad password must fail"));
            assert!(
                bad_err.contains("authentication failed"),
                "unexpected error: {bad_err}"
            );

            // Good password + remote DNS (`localhost` -> ATYP=0x03)
            let mut s5_stream = connect_via_proxy(
                &s5_cfg,
                "secret",
                "localhost",
                echo_addr.port(),
                Duration::from_secs(5),
            )
            .await
            .expect("SOCKS5 connect should succeed");
            s5_stream.write_all(b"ping-s5").await.unwrap();
            let mut reply = [0u8; 7];
            s5_stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ping-s5");

            // 2. HTTP CONNECT with Basic auth (407 on wrong password, 200 on right password)
            let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http_addr = http_listener.local_addr().unwrap();
            let expected_basic = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(b"bob:hunter2")
            );
            tokio::spawn(async move {
                while let Ok((mut c, _)) = http_listener.accept().await {
                    let expected_auth = expected_basic.clone();
                    tokio::spawn(async move {
                        let mut hdr = Vec::new();
                        let mut b = [0u8; 1];
                        while c.read(&mut b).await.unwrap_or(0) == 1 {
                            hdr.push(b[0]);
                            if hdr.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        let text = String::from_utf8_lossy(&hdr);
                        let first = text.lines().next().unwrap_or("");
                        let target = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                        let authed = text.lines().any(|l| {
                            l.to_ascii_lowercase()
                                .starts_with("proxy-authorization:")
                                && l.contains(&expected_auth)
                        });
                        if !authed {
                            let _ = c
                                .write_all(
                                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        let mut up = TcpStream::connect(&target).await.unwrap();
                        let _ = c
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                    });
                }
            });

            let http_cfg = ProxySettings {
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: http_addr.port(),
                username: "bob".into(),
                accept_invalid_cert: false,
            };
            let err407 = connect_via_proxy(
                &http_cfg,
                "nope",
                "127.0.0.1",
                echo_addr.port(),
                Duration::from_secs(5),
            )
            .await;
            assert!(format!("{:#}", err407.err().unwrap()).contains("407"));

            let mut http_stream = connect_via_proxy(
                &http_cfg,
                "hunter2",
                "127.0.0.1",
                echo_addr.port(),
                Duration::from_secs(5),
            )
            .await
            .expect("HTTP CONNECT should succeed");
            http_stream.write_all(b"ping-ht").await.unwrap();
            let mut reply_ht = [0u8; 7];
            http_stream.read_exact(&mut reply_ht).await.unwrap();
            assert_eq!(&reply_ht, b"ping-ht");

            // 3. probe_proxy_latency end-to-end RTT check
            let (rtt, reached_target) = probe_proxy_latency(
                &s5_cfg,
                "secret",
                "127.0.0.1",
                echo_addr.port(),
                Duration::from_secs(5),
            )
            .await
            .expect("probe_proxy_latency should succeed");
            assert!(reached_target);
            assert!(rtt < Duration::from_secs(5));
        });
    }
}
