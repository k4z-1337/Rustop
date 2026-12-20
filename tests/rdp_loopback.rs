use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
use tempfile::tempdir;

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
