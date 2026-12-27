use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ironrdp::input::MouseButton;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent,
    PixelFormat, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
    ServerResult, TlsIdentityCtx,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustop::certs::{TrustedCertStore, sha256_fingerprint};
use rustop::keymap::combo_win_key;
use rustop::profile::{ConnectionProfile, ProxyKind, ProxySettings, ServerAuthLevel};
use rustop::session::{ActiveSession, CertTrustDecision, SessionCredentials, SessionState};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct CapturedInputs {
    keyboard: Vec<KeyboardEvent>,
    mouse: Vec<MouseEvent>,
}

struct TestInputHandler {
    captured: Arc<Mutex<CapturedInputs>>,
}

impl RdpServerInputHandler for TestInputHandler {
    fn keyboard(&mut self, event: KeyboardEvent) {
        self.captured.lock().unwrap().keyboard.push(event);
    }

    fn mouse(&mut self, event: MouseEvent) {
        self.captured.lock().unwrap().mouse.push(event);
    }
}

struct SolidColorUpdates {
    sent: bool,
    width: u16,
    height: u16,
    rgb: [u8; 3],
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for SolidColorUpdates {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        if !self.sent {
            self.sent = true;
            let w = usize::from(self.width);
            let h = usize::from(self.height);
            // PixelFormat::RgbA32 = [R, G, B, A]
            let mut data = vec![0u8; w * h * 4];
            for px in data.chunks_exact_mut(4) {
                px[0] = self.rgb[0];
                px[1] = self.rgb[1];
                px[2] = self.rgb[2];
                px[3] = 255;
            }
            return Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
                x: 0,
                y: 0,
                width: NonZeroU16::new(self.width).unwrap(),
                height: NonZeroU16::new(self.height).unwrap(),
                format: PixelFormat::RgbA32,
                data: data.into(),
                stride: NonZeroUsize::new(w * 4).unwrap(),
            })));
        }
        // Keep session alive waiting for client input / disconnect
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(None)
    }
}

struct TestDisplay {
    width: u16,
    height: u16,
    rgb: [u8; 3],
}

#[async_trait::async_trait]
impl RdpServerDisplay for TestDisplay {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize {
            width: self.width,
            height: self.height,
        }
    }

    async fn updates(
        &mut self,
        _ctx: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(SolidColorUpdates {
            sent: false,
            width: self.width,
            height: self.height,
            rgb: self.rgb,
        }))
    }
}

/// Spawns a real TLS-protected IronRDP server on an ephemeral localhost port.
/// Returns `(bound_addr, expected_cert_sha256, captured_inputs, shutdown_sender)`.
fn start_loopback_rdp_server(
    width: u16,
    height: u16,
    rgb: [u8; 3],
) -> (
    SocketAddr,
    String,
    Arc<Mutex<CapturedInputs>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let cert_key =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed test cert");
    let expected_fp = sha256_fingerprint(cert_key.cert.der());

    let dir = tempdir().unwrap();
    let cert_path = dir.path().join("server-cert.pem");
    let key_path = dir.path().join("server-key.pem");
    std::fs::write(&cert_path, cert_key.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_key.signing_key.serialize_pem()).unwrap();

    let identity = TlsIdentityCtx::init_from_paths(&cert_path, &key_path).expect("load TLS ctx");
    let acceptor = identity.make_acceptor().expect("build TLS acceptor");

    // Pick a free ephemeral port cleanly
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let captured = Arc::new(Mutex::new(CapturedInputs::default()));
    let captured_srv = Arc::clone(&captured);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    std::thread::spawn(move || {
        let _keep_dir = dir;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let mut server = RdpServer::builder()
                .with_addr(addr)
                .with_tls(acceptor)
                .with_input_handler(TestInputHandler {
                    captured: captured_srv,
                })
                .with_display_handler(TestDisplay { width, height, rgb })
                .build();
            tokio::select! {
                _ = server.run() => {}
                _ = shutdown_rx => {}
            }
        });
    });

    // Give the server thread a brief moment to bind the listener
    std::thread::sleep(Duration::from_millis(120));

    (addr, expected_fp, captured, shutdown_tx)
}

fn make_loopback_profile(addr: SocketAddr, auth_level: ServerAuthLevel) -> ConnectionProfile {
    let mut p = ConnectionProfile {
        name: "Loopback Test".into(),
        ..Default::default()
    };
    p.general.computer = addr.to_string();
    p.general.username = "rustop_test".into();
    p.display.width = 640;
    p.display.height = 480;
    p.local_resources.redirect_clipboard = false;
    p.experience.enable_gfx = false;
    p.experience.persistent_bitmap_caching = false;
    p.experience.auto_reconnect = false;
    p.advanced.enable_tls = true;
    p.advanced.enable_nla = false;
    p.advanced.server_auth_level = auth_level;
    p.advanced.connection_timeout_secs = 10;
    p
}

#[test]
fn loopback_rdp_full_tls_prompt_render_input_screenshot_and_disconnect() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let test_rgb = [36u8, 120, 224]; // Rustop signature blue
    let (addr, expected_fp, captured, shutdown_tx) = start_loopback_rdp_server(640, 480, test_rgb);

    let profile = make_loopback_profile(addr, ServerAuthLevel::WarnMe);
    let trusted_certs = Arc::new(Mutex::new(TrustedCertStore::default()));
    let (cert_tx, cert_rx) = std::sync::mpsc::channel();
    let repaint = Arc::new(|| {});

    let mut session = ActiveSession::start(
        profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            proxy_password: String::new(),
        },
        rt.handle(),
        Arc::clone(&trusted_certs),
        cert_tx,
        repaint,
    )
    .expect("start ActiveSession");

    // 1. Verify interactive Certificate Trust prompt fires with exact X.509 SHA-256 fingerprint
    let prompt = cert_rx
        .recv_timeout(Duration::from_secs(8))
        .expect("expected interactive CertTrustPrompt for self-signed server");
    assert_eq!(prompt.info.fingerprint_sha256, expected_fp);
    assert!(prompt.previous_fingerprint.is_none());
    prompt
        .responder
        .send(CertTrustDecision::TrustAlways)
        .expect("send TrustAlways");

    // 2. Wait for Connected state AND rendered RGB pixels from the remote server
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    let mut got_expected_pixels = false;
    while Instant::now() < deadline {
        {
            let st = session.shared.lock().unwrap();
            if st.state == SessionState::Connected {
                connected = true;
            }
            if st.frame_generation > 0 && st.rgba.len() >= 4 {
                // Check center pixel matches Rustop blue (within minor codec tolerance)
                let center_idx = ((240 * usize::from(st.width)) + 320) * 4;
                if center_idx + 3 < st.rgba.len() {
                    let (r, g, b) = (
                        st.rgba[center_idx],
                        st.rgba[center_idx + 1],
                        st.rgba[center_idx + 2],
                    );
                    if r.abs_diff(test_rgb[0]) <= 8
                        && g.abs_diff(test_rgb[1]) <= 8
                        && b.abs_diff(test_rgb[2]) <= 8
                    {
                        got_expected_pixels = true;
                        break;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(connected, "RDP session did not reach Connected state");
    assert!(
        got_expected_pixels,
        "RDP framebuffer did not receive expected server pixels"
    );

    // Verify certificate was TOFU-pinned in TrustedCertStore
    {
        let store = trusted_certs.lock().unwrap();
        assert!(
            store.is_trusted(&prompt.info.endpoint, &expected_fp),
            "TrustAlways should persist fingerprint into TrustedCertStore"
        );
    }

    // 3. Verify lossless PNG screenshot export from live framebuffer
    let shot_dir = tempdir().unwrap();
    let shot_path = shot_dir.path().join("rustop_test.png");
    session
        .save_screenshot(&shot_path)
        .expect("save screenshot PNG");
    let shot_bytes = std::fs::read(&shot_path).unwrap();
    assert!(
        shot_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "screenshot must be a valid PNG"
    );

    // 4. Verify live mouse & keyboard input roundtrip reaches the server
    session.send_mouse_move(123, 234);
    session.send_mouse_button(MouseButton::Left, true);
    session.send_mouse_button(MouseButton::Left, false);
    session.send_operations(combo_win_key());

    let input_deadline = Instant::now() + Duration::from_secs(5);
    let mut got_mouse = false;
    let mut got_key = false;
    while Instant::now() < input_deadline {
        let cap = captured.lock().unwrap();
        if !cap.mouse.is_empty() {
            got_mouse = true;
        }
        if !cap.keyboard.is_empty() {
            got_key = true;
        }
        if got_mouse && got_key {
            break;
        }
        drop(cap);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(got_mouse, "server did not receive mouse events");
    assert!(got_key, "server did not receive keyboard events");

    // 5. Graceful disconnect
    session.disconnect();
    let _ = shutdown_tx.send(());
}

#[test]
fn loopback_rdp_strict_rejects_untrusted_and_pinned_auto_trusts() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let (addr, expected_fp, _captured, shutdown_tx) =
        start_loopback_rdp_server(640, 480, [10, 20, 30]);

    // A) Strict mode (DoNotConnect) must fail against self-signed server
    let strict_profile = make_loopback_profile(addr, ServerAuthLevel::DoNotConnect);
    let (cert_tx, _cert_rx) = std::sync::mpsc::channel();
    let mut strict_session = ActiveSession::start(
        strict_profile,
        SessionCredentials::default(),
        rt.handle(),
        Arc::new(Mutex::new(TrustedCertStore::default())),
        cert_tx,
        Arc::new(|| {}),
    )
    .expect("start strict session");

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut strict_failed = false;
    while Instant::now() < deadline {
        let st = strict_session.shared.lock().unwrap();
        if matches!(
            st.state,
            SessionState::Failed(_) | SessionState::Disconnected(_)
        ) {
            strict_failed = true;
            break;
        }
        drop(st);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        strict_failed,
        "Strict authentication mode must reject untrusted self-signed cert"
    );
    strict_session.disconnect();

    // B) Pre-pinned TOFU fingerprint in WarnMe mode connects with ZERO user prompt
    let mut store = TrustedCertStore::default();
    let pinned_info = rustop::certs::CertificateInfo {
        endpoint: addr.to_string(),
        fingerprint_sha256: expected_fp.clone(),
        subject: "CN=127.0.0.1".into(),
        issuer: "CN=127.0.0.1".into(),
        not_before: "-".into(),
        not_after: "-".into(),
        validation_error: String::new(),
    };
    store.trust(&pinned_info);
    // Also trust bare host key if IronRDP passes host without port
    let mut pinned_host = pinned_info.clone();
    pinned_host.endpoint = "127.0.0.1".into();
    store.trust(&pinned_host);

    let warn_profile = make_loopback_profile(addr, ServerAuthLevel::WarnMe);
    let (cert_tx2, cert_rx2) = std::sync::mpsc::channel();
    let mut pinned_session = ActiveSession::start(
        warn_profile,
        SessionCredentials::default(),
        rt.handle(),
        Arc::new(Mutex::new(store)),
        cert_tx2,
        Arc::new(|| {}),
    )
    .expect("start pinned session");

    let deadline2 = Instant::now() + Duration::from_secs(8);
    let mut pinned_connected = false;
    while Instant::now() < deadline2 {
        if cert_rx2.try_recv().is_ok() {
            panic!("TOFU-pinned host should NOT trigger interactive cert prompt again");
        }
        let st = pinned_session.shared.lock().unwrap();
        if st.state == SessionState::Connected {
            pinned_connected = true;
            break;
        }
        drop(st);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        pinned_connected,
        "Pre-pinned TOFU host should connect smoothly without prompting"
    );

    pinned_session.disconnect();
    let _ = shutdown_tx.send(());
}

// ── End-to-End RDP over SOCKS5 / SOCKS4a / HTTP / HTTPS Proxy Tests ──────────

fn spawn_test_socks5_proxy(
    rt: &tokio::runtime::Handle,
    expected_user: &'static str,
    expected_pass: &'static str,
) -> SocketAddr {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let _enter = rt.enter();
    let listener = TcpListener::from_std(std_listener).unwrap();
    rt.spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = client.write_all(&[0x05, 0xFF]).await;
                    return;
                }
                let _ = client.write_all(&[0x05, 0x02]).await;

                // RFC 1929 Username/Password subnegotiation
                let mut ah = [0u8; 2];
                if client.read_exact(&mut ah).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; usize::from(ah[1])];
                if client.read_exact(&mut u).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut p = vec![0u8; usize::from(plen[0])];
                if client.read_exact(&mut p).await.is_err() {
                    return;
                }
                if u != expected_user.as_bytes() || p != expected_pass.as_bytes() {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;

                // CONNECT request
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                    return;
                }
                let target = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = client.read_exact(&mut ip).await;
                        let mut port = [0u8; 2];
                        let _ = client.read_exact(&mut port).await;
                        format!("{}:{}", Ipv4Addr::from(ip), u16::from_be_bytes(port))
                    }
                    0x03 => {
                        let mut dlen = [0u8; 1];
                        let _ = client.read_exact(&mut dlen).await;
                        let mut dom = vec![0u8; usize::from(dlen[0])];
                        let _ = client.read_exact(&mut dom).await;
                        let mut port = [0u8; 2];
                        let _ = client.read_exact(&mut port).await;
                        format!(
                            "{}:{}",
                            String::from_utf8_lossy(&dom),
                            u16::from_be_bytes(port)
                        )
                    }
                    _ => return,
                };
                match TcpStream::connect(&target).await {
                    Ok(mut upstream) => {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                    Err(_) => {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    }
                }
            });
        }
    });
    addr
}

fn spawn_test_socks4a_proxy(rt: &tokio::runtime::Handle) -> SocketAddr {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let _enter = rt.enter();
    let listener = TcpListener::from_std(std_listener).unwrap();
    rt.spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x04 || hdr[1] != 0x01 {
                    return;
                }
                let port = u16::from_be_bytes([hdr[2], hdr[3]]);
                let ip = [hdr[4], hdr[5], hdr[6], hdr[7]];
                // Read null-terminated userid
                let mut b = [0u8; 1];
                while client.read_exact(&mut b).await.is_ok() && b[0] != 0 {}
                let target = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
                    // SOCKS4a domain
                    let mut dom = Vec::new();
                    while client.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                        dom.push(b[0]);
                    }
                    format!("{}:{port}", String::from_utf8_lossy(&dom))
                } else {
                    format!("{}:{port}", Ipv4Addr::from(ip))
                };
                match TcpStream::connect(&target).await {
                    Ok(mut upstream) => {
                        let _ = client.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                    Err(_) => {
                        let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                    }
                }
            });
        }
    });
    addr
}

async fn handle_http_connect_stream<S>(mut client: S, expected_basic_auth: Option<String>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while client.read(&mut b).await.unwrap_or(0) == 1 {
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&hdr);
    let first = text.lines().next().unwrap_or("");
    let target = first.split_whitespace().nth(1).unwrap_or("").to_owned();
    if let Some(expected) = expected_basic_auth {
        let ok = text.lines().any(|l| {
            l.to_ascii_lowercase().starts_with("proxy-authorization:") && l.contains(&expected)
        });
        if !ok {
            let _ = client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            return;
        }
    }
    match TcpStream::connect(&target).await {
        Ok(mut upstream) => {
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    }
}

fn spawn_test_http_proxy(
    rt: &tokio::runtime::Handle,
    auth: Option<(&'static str, &'static str)>,
    use_tls: bool,
) -> SocketAddr {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let expected_basic = auth.map(|(u, p)| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}").as_bytes())
        )
    });
    let tls_acceptor = if use_tls {
        let ck = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![ck.cert.der().clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
            )
            .unwrap();
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
    } else {
        None
    };

    let _enter = rt.enter();
    let listener = TcpListener::from_std(std_listener).unwrap();
    rt.spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let expected = expected_basic.clone();
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Some(acc) = acceptor {
                    if let Ok(tls_stream) = acc.accept(client).await {
                        handle_http_connect_stream(tls_stream, expected).await;
                    }
                } else {
                    handle_http_connect_stream(client, expected).await;
                }
            });
        }
    });
    addr
}

fn wait_for_connected_with_pixels(session: &ActiveSession, expected_rgb: [u8; 3]) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let st = session.shared.lock().unwrap();
        if let SessionState::Failed(ref err) = st.state {
            panic!("proxied RDP session failed unexpectedly: {err}");
        }
        if st.state == SessionState::Connected && st.frame_generation > 0 && st.rgba.len() >= 4 {
            let idx = ((240 * usize::from(st.width)) + 320) * 4;
            if idx + 3 < st.rgba.len()
                && st.rgba[idx].abs_diff(expected_rgb[0]) <= 8
                && st.rgba[idx + 1].abs_diff(expected_rgb[1]) <= 8
                && st.rgba[idx + 2].abs_diff(expected_rgb[2]) <= 8
            {
                return;
            }
        }
        drop(st);
        std::thread::sleep(Duration::from_millis(35));
    }
    panic!("proxied RDP session did not reach Connected state with expected pixels in time");
}

#[test]
fn loopback_rdp_over_socks5_socks4a_http_and_https_proxies() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let test_rgb = [52u8, 199, 89]; // Crisp green to confirm live proxied pixels
    let (rdp_addr, expected_fp, _captured, shutdown_tx) =
        start_loopback_rdp_server(640, 480, test_rgb);

    // 1. Authenticated SOCKS5 proxy + verify TOFU cert prompt shows REAL target endpoint (not loopback tunnel!)
    let s5_addr = spawn_test_socks5_proxy(rt.handle(), "proxyuser", "proxypass");
    let mut s5_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    s5_profile.advanced.proxy = ProxySettings {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".into(),
        port: s5_addr.port(),
        username: "proxyuser".into(),
        accept_invalid_cert: false,
    };
    let trusted = Arc::new(Mutex::new(TrustedCertStore::default()));
    let (cert_tx, cert_rx) = std::sync::mpsc::channel();
    let mut s5_session = ActiveSession::start(
        s5_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            proxy_password: "proxypass".into(),
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx,
        Arc::new(|| {}),
    )
    .expect("start SOCKS5 proxied session");

    let prompt = cert_rx
        .recv_timeout(Duration::from_secs(8))
        .expect("SOCKS5 proxied RDP should still verify server certificate");
    assert_eq!(
        prompt.info.endpoint,
        rdp_addr.to_string(),
        "TOFU certificate endpoint must be the REAL remote target, never the local proxy tunnel"
    );
    assert_eq!(prompt.info.fingerprint_sha256, expected_fp);
    prompt
        .responder
        .send(CertTrustDecision::TrustAlways)
        .unwrap();
    wait_for_connected_with_pixels(&s5_session, test_rgb);
    s5_session.disconnect();

    // 2. SOCKS4a proxy (reusing the pinned TOFU cert from step 1 — zero cert prompt!)
    let s4_addr = spawn_test_socks4a_proxy(rt.handle());
    let mut s4_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    s4_profile.general.computer = format!("localhost:{}", rdp_addr.port());
    s4_profile.advanced.proxy = ProxySettings {
        kind: ProxyKind::Socks4,
        host: "127.0.0.1".into(),
        port: s4_addr.port(),
        username: "rustop".into(),
        accept_invalid_cert: false,
    };
    let mut s4_trusted = TrustedCertStore::default();
    let mut s4_info = prompt.info.clone();
    s4_info.endpoint = format!("localhost:{}", rdp_addr.port());
    s4_trusted.trust(&s4_info);
    let (cert_tx4, _cert_rx4) = std::sync::mpsc::channel();
    let mut s4_session = ActiveSession::start(
        s4_profile,
        SessionCredentials::default(),
        rt.handle(),
        Arc::new(Mutex::new(s4_trusted)),
        cert_tx4,
        Arc::new(|| {}),
    )
    .expect("start SOCKS4a proxied session");
    wait_for_connected_with_pixels(&s4_session, test_rgb);
    s4_session.disconnect();

    // 3. Authenticated HTTP CONNECT proxy
    let http_addr = spawn_test_http_proxy(rt.handle(), Some(("httpu", "httpp")), false);
    let mut http_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    http_profile.advanced.proxy = ProxySettings {
        kind: ProxyKind::Http,
        host: "127.0.0.1".into(),
        port: http_addr.port(),
        username: "httpu".into(),
        accept_invalid_cert: false,
    };
    let (cert_tx_h, _cert_rx_h) = std::sync::mpsc::channel();
    let mut http_session = ActiveSession::start(
        http_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            proxy_password: "httpp".into(),
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx_h,
        Arc::new(|| {}),
    )
    .expect("start HTTP CONNECT proxied session");
    wait_for_connected_with_pixels(&http_session, test_rgb);
    http_session.disconnect();

    // 4. Authenticated HTTPS (TLS) CONNECT proxy with self-signed proxy certificate
    let https_addr = spawn_test_http_proxy(rt.handle(), Some(("tlsu", "tlsp")), true);
    let mut https_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    https_profile.advanced.proxy = ProxySettings {
        kind: ProxyKind::Https,
        host: "127.0.0.1".into(),
        port: https_addr.port(),
        username: "tlsu".into(),
        accept_invalid_cert: true,
    };
    let (cert_tx_s, _cert_rx_s) = std::sync::mpsc::channel();
    let mut https_session = ActiveSession::start(
        https_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            proxy_password: "tlsp".into(),
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx_s,
        Arc::new(|| {}),
    )
    .expect("start HTTPS CONNECT proxied session");
    wait_for_connected_with_pixels(&https_session, test_rgb);
    https_session.disconnect();

    // 5. Negative test: wrong SOCKS5 password surfaces clear proxy error message to UI
    let mut bad_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    bad_profile.advanced.proxy = ProxySettings {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".into(),
        port: s5_addr.port(),
        username: "proxyuser".into(),
        accept_invalid_cert: false,
    };
    let (cert_tx_bad, _cert_rx_bad) = std::sync::mpsc::channel();
    let mut bad_session = ActiveSession::start(
        bad_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            proxy_password: "WRONG_PASSWORD".into(),
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx_bad,
        Arc::new(|| {}),
    )
    .expect("start bad-auth proxied session");

    let fail_deadline = Instant::now() + Duration::from_secs(8);
    let mut surfaced_proxy_error = None;
    while Instant::now() < fail_deadline {
        let st = bad_session.shared.lock().unwrap();
        if let SessionState::Failed(ref msg) = st.state {
            surfaced_proxy_error = Some(msg.clone());
            break;
        }
        drop(st);
        std::thread::sleep(Duration::from_millis(30));
    }
    let err_msg = surfaced_proxy_error.expect("wrong proxy password must fail session");
    assert!(
        err_msg.contains("SOCKS5 proxy authentication failed"),
        "expected friendly SOCKS5 auth error, got: {err_msg}"
    );
    bad_session.disconnect();

    let _ = shutdown_tx.send(());
}
