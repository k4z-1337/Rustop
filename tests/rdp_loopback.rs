use std::collections::VecDeque;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ironrdp::input::MouseButton;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent,
    PixelFormat, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler,
    ServerResult, TlsIdentityCtx,
};
use rustop::certs::{TrustedCertStore, sha256_fingerprint};
use rustop::keymap::combo_win_key;
use rustop::profile::{ConnectionProfile, ServerAuthLevel};
use rustop::session::{ActiveSession, CertTrustDecision, SessionCredentials, SessionState};
use rustop::wireguard::{WireGuardSecrets, parse_wireguard_conf, probe_wireguard_tunnel};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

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
            wireguard_secrets: WireGuardSecrets::default(),
            ..Default::default()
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

// ── End-to-End RDP over Pure-Rust Userspace WireGuard Tunnel Tests ───────────

struct TestVirtualIpDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct TestRxToken(Vec<u8>);
impl RxToken for TestRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TestTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for TestTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TestVirtualIpDevice {
    type RxToken<'a>
        = TestRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TestTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((TestRxToken(pkt), TestTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TestTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

/// Spawns a real in-process WireGuard peer server (`boringtun` + `smoltcp`) listening on a
/// loopback UDP port, exposing tunnel IP `10.99.0.1:<rdp_port>` inside WireGuard and forwarding
/// accepted TCP streams straight to the real local TLS `ironrdp-server`.
fn spawn_test_wireguard_peer(
    rt: &tokio::runtime::Handle,
    server_priv: [u8; 32],
    client_pub: [u8; 32],
    psk: [u8; 32],
    tunnel_listen_port: u16,
    upstream_rdp_addr: SocketAddr,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    std_udp.set_nonblocking(true).unwrap();
    let udp_addr = std_udp.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let _enter = rt.enter();
    let udp = UdpSocket::from_std(std_udp).unwrap();

    rt.spawn(async move {
        let mut tunn = Tunn::new(
            StaticSecret::from(server_priv),
            PublicKey::from(client_pub),
            Some(psk),
            None,
            100,
            None,
        );
        let mut device = TestVirtualIpDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let start = Instant::now();
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = 0x1337_CAFE;
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::new(10, 99, 0, 1),
                24,
            )));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
        );
        srv_sock.set_nagle_enabled(false);
        srv_sock.listen(tunnel_listen_port).unwrap();
        let srv_handle = sockets.add(srv_sock);

        let mut client_udp_peer: Option<SocketAddr> = None;
        let mut upstream: Option<TcpStream> = None;
        let mut udp_in = vec![0u8; 65_536];
        let mut wg_out = vec![0u8; 4096];
        let mut tcp_chunk = vec![0u8; 32 * 1024];
        let mut up_in = vec![0u8; 32 * 1024];

        loop {
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut device, &mut sockets);
            if let Some(peer) = client_udp_peer {
                while let Some(ip_pkt) = device.tx.pop_front() {
                    if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&ip_pkt, &mut wg_out)
                    {
                        let _ = udp.send_to(enc, peer).await;
                    }
                }
            }

            let state = sockets.get::<tcp::Socket>(srv_handle).state();
            if state == TcpState::Established && upstream.is_none() {
                if let Ok(s) = TcpStream::connect(upstream_rdp_addr).await {
                    let _ = s.set_nodelay(true);
                    upstream = Some(s);
                }
            } else if matches!(
                state,
                TcpState::Closed
                    | TcpState::CloseWait
                    | TcpState::Closing
                    | TcpState::LastAck
                    | TcpState::TimeWait
            ) {
                upstream = None;
                let s = sockets.get_mut::<tcp::Socket>(srv_handle);
                s.abort();
                let _ = s.listen(tunnel_listen_port);
            }

            // Forward client RDP bytes (from WireGuard tunnel) -> local ironrdp-server
            let mut from_wg = 0usize;
            {
                let s = sockets.get_mut::<tcp::Socket>(srv_handle);
                if s.can_recv()
                    && let Ok(n) = s.recv_slice(&mut tcp_chunk)
                {
                    from_wg = n;
                }
            }
            if from_wg > 0
                && let Some(ref mut up) = upstream
            {
                let _ = up.write_all(&tcp_chunk[..from_wg]).await;
                continue;
            }

            let can_send_to_wg = sockets.get::<tcp::Socket>(srv_handle).can_send();
            let has_up = upstream.is_some();

            tokio::select! {
                _ = &mut stop_rx => break,
                recv = udp.recv_from(&mut udp_in) => {
                    if let Ok((n, from)) = recv {
                        client_udp_peer = Some(from);
                        let mut dec = vec![0u8; 4096];
                        match tunn.decapsulate(Some(from.ip()), &udp_in[..n], &mut dec) {
                            TunnResult::WriteToNetwork(resp) => {
                                let _ = udp.send_to(resp, from).await;
                                loop {
                                    let mut drain = vec![0u8; 4096];
                                    match tunn.decapsulate(None, &[], &mut drain) {
                                        TunnResult::WriteToNetwork(p) => {
                                            let _ = udp.send_to(p, from).await;
                                        }
                                        _ => break,
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip, _)
                            | TunnResult::WriteToTunnelV6(ip, _) => {
                                device.rx.push_back(ip.to_vec());
                            }
                            _ => {}
                        }
                    }
                }
                up_read = async {
                    if let Some(ref mut up) = upstream {
                        up.read(&mut up_in).await
                    } else {
                        std::future::pending().await
                    }
                }, if has_up && can_send_to_wg => {
                    match up_read {
                        Ok(0) | Err(_) => {
                            upstream = None;
                            sockets.get_mut::<tcp::Socket>(srv_handle).close();
                        }
                        Ok(n) => {
                            let _ = sockets.get_mut::<tcp::Socket>(srv_handle).send_slice(&up_in[..n]);
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    });

    (udp_addr, stop_tx)
}

fn wait_for_connected_with_pixels(session: &ActiveSession, expected_rgb: [u8; 3]) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let st = session.shared.lock().unwrap();
        if let SessionState::Failed(ref err) = st.state {
            panic!("WireGuard RDP session failed unexpectedly: {err}");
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
    panic!("WireGuard RDP session did not reach Connected state with expected pixels in time");
}

#[test]
fn loopback_rdp_over_userspace_wireguard_tunnel() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let test_rgb = [52u8, 199, 89];
    let (rdp_addr, expected_fp, _captured, rdp_shutdown) =
        start_loopback_rdp_server(640, 480, test_rgb);

    // Real X25519 keypairs + PresharedKey for client & peer
    let client_priv = [0x11u8; 32];
    let client_pub = *PublicKey::from(&StaticSecret::from(client_priv)).as_bytes();
    let server_priv = [0x22u8; 32];
    let server_pub = *PublicKey::from(&StaticSecret::from(server_priv)).as_bytes();
    let psk = [0x33u8; 32];

    let (wg_udp_addr, wg_shutdown) = spawn_test_wireguard_peer(
        rt.handle(),
        server_priv,
        client_pub,
        psk,
        rdp_addr.port(),
        rdp_addr,
    );

    let b64 = base64::engine::general_purpose::STANDARD;
    let wg_conf_text = format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = 10.99.0.2/24\n\
         MTU = 1280\n\
         \n\
         [Peer]\n\
         PublicKey = {}\n\
         PresharedKey = {}\n\
         AllowedIPs = 0.0.0.0/0\n\
         Endpoint = {}\n\
         PersistentKeepalive = 15\n",
        b64.encode(client_priv),
        b64.encode(server_pub),
        b64.encode(psk),
        wg_udp_addr
    );
    let parsed_wg = parse_wireguard_conf(&wg_conf_text, Some("test-vpn.conf".into()))
        .expect("parse test WireGuard .conf");

    // 1. Verify probe_wireguard_tunnel succeeds (real Noise IK handshake + real TCP inside WireGuard!)
    let (hs_rtt, tcp_rtt) = rt
        .block_on(probe_wireguard_tunnel(
            &parsed_wg.settings,
            &parsed_wg.secrets,
            "10.99.0.1",
            rdp_addr.port(),
            Duration::from_secs(6),
        ))
        .expect("WireGuard probe should succeed");
    assert!(hs_rtt < Duration::from_secs(5));
    assert!(tcp_rtt.is_some());

    // 2. Full live TLS RDP session over WireGuard targeting tunnel-only IP `10.99.0.1:<rdp_port>`
    //    (cannot be reached without WireGuard!)
    let mut wg_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    let tunnel_target_endpoint = format!("10.99.0.1:{}", rdp_addr.port());
    wg_profile.general.computer = tunnel_target_endpoint.clone();
    wg_profile.advanced.wireguard = parsed_wg.settings.clone();

    let trusted = Arc::new(Mutex::new(TrustedCertStore::default()));
    let (cert_tx, cert_rx) = std::sync::mpsc::channel();
    let mut wg_session = ActiveSession::start(
        wg_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            wireguard_secrets: parsed_wg.secrets.clone(),
            ..Default::default()
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx,
        Arc::new(|| {}),
    )
    .expect("start WireGuard RDP session");

    let prompt = match cert_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(p) => p,
        Err(e) => {
            let st = wg_session.shared.lock().unwrap();
            panic!(
                "WireGuard RDP session should trigger real TLS certificate prompt: {e:?} (session_state={:?}, logs={:?})",
                st.state, st.logs
            );
        }
    };
    assert_eq!(
        prompt.info.endpoint, tunnel_target_endpoint,
        "TOFU certificate endpoint must be the real tunnel target 10.99.0.1:<port>, not 127.0.0.1"
    );
    assert_eq!(prompt.info.fingerprint_sha256, expected_fp);
    prompt
        .responder
        .send(CertTrustDecision::TrustAlways)
        .unwrap();

    wait_for_connected_with_pixels(&wg_session, test_rgb);
    wg_session.disconnect();

    // 3. Negative test: mismatched peer public key fails with friendly WireGuard handshake error
    let mut bad_profile = make_loopback_profile(rdp_addr, ServerAuthLevel::WarnMe);
    bad_profile.general.computer = tunnel_target_endpoint;
    bad_profile.advanced.connection_timeout_secs = 2;
    bad_profile.advanced.wireguard = parsed_wg.settings;
    bad_profile.advanced.wireguard.peer_public_key = b64.encode([0x99u8; 32]);

    let (cert_tx_bad, _cert_rx_bad) = std::sync::mpsc::channel();
    let mut bad_session = ActiveSession::start(
        bad_profile,
        SessionCredentials {
            rdp_password: String::new(),
            gateway_password: String::new(),
            wireguard_secrets: parsed_wg.secrets,
            ..Default::default()
        },
        rt.handle(),
        Arc::clone(&trusted),
        cert_tx_bad,
        Arc::new(|| {}),
    )
    .expect("start bad-key WireGuard session");

    let fail_deadline = Instant::now() + Duration::from_secs(10);
    let mut err_out = None;
    while Instant::now() < fail_deadline {
        let st = bad_session.shared.lock().unwrap();
        if let SessionState::Failed(ref msg) = st.state {
            err_out = Some(msg.clone());
            break;
        }
        drop(st);
        std::thread::sleep(Duration::from_millis(40));
    }
    let err_msg = err_out.expect("wrong WireGuard peer key must fail with timeout error");
    assert!(
        err_msg.contains("WireGuard"),
        "expected friendly WireGuard error message, got: {err_msg}"
    );
    bad_session.disconnect();

    let _ = wg_shutdown.send(());
    let _ = rdp_shutdown.send(());
}
