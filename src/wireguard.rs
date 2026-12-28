//! Pure-Rust userspace WireGuard tunnel engine (`boringtun` + `smoltcp`).
//!
//! Parses standard WireGuard `.conf` files (`[Interface]` + `[Peer]`), establishes a
//! real Noise IK encrypted UDP tunnel without requiring admin privileges, Wintun drivers,
//! or OS routing-table modifications, and bridges IronRDP's TCP stream over an in-process
//! Layer-3 `smoltcp` TCP/IP + DNS stack.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns;
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    DnsQueryType, HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr, Ipv6Address, Ipv6Cidr,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tracing::{debug, info, trace, warn};

use crate::profile::WireGuardSettings;

const WG_OVERHEAD_BYTES: usize = 148;
const TCP_SOCKET_BUF_SIZE: usize = 512 * 1024;
const LOCAL_TX_HIGH_WATER: usize = 512 * 1024;
const UDP_SOCKET_BUF_SIZE: usize = 2 * 1024 * 1024;
const MAX_UDP_BATCH: usize = 64;
static NEXT_EPHEMERAL_PORT: AtomicU16 = AtomicU16::new(49_152);
static NEXT_TUNN_INDEX: AtomicU32 = AtomicU32::new(1);

/// Secret key material kept strictly in memory / OS Keyring (never written to `profiles.toml`).
#[derive(Debug, Clone, Default)]
pub struct WireGuardSecrets {
    pub private_key: String,
    pub preshared_key: String,
}

/// Complete parsed result of a standard WireGuard `.conf` file.
#[derive(Debug, Clone)]
pub struct ParsedWireGuardConf {
    pub settings: WireGuardSettings,
    pub secrets: WireGuardSecrets,
}

/// Decodes a standard 44-char base64 WireGuard 32-byte key.
pub fn decode_wg_key(raw: &str, label: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("WireGuard {label} is missing.");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .with_context(|| format!("WireGuard {label} is not valid base64"))?;
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow!("WireGuard {label} must decode to exactly 32 bytes"))?;
    Ok(key)
}

/// Derives the base64-encoded public key from a base64-encoded WireGuard private key.
pub fn derive_public_key_b64(private_key_b64: &str) -> Result<String> {
    let priv_bytes = decode_wg_key(private_key_b64, "PrivateKey")?;
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    Ok(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

/// Shortens a 44-char base64 public key for compact UI display (e.g. `AbCd1234…wXyZ=`).
pub fn short_key_preview(key: &str) -> String {
    let k = key.trim();
    if k.len() <= 16 {
        return k.to_owned();
    }
    format!("{}…{}", &k[..8], &k[k.len() - 6..])
}

/// Parses a standard WireGuard `.conf` file (`[Interface]` and `[Peer]` sections).
pub fn parse_wireguard_conf(
    conf_text: &str,
    config_name: Option<String>,
) -> Result<ParsedWireGuardConf> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
        Other,
    }

    let mut section = Section::None;
    let mut private_key = String::new();
    let mut addresses: Vec<String> = Vec::new();
    let mut dns_servers: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;

    let mut peer_public_key = String::new();
    let mut preshared_key = String::new();
    let mut endpoint = String::new();
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;
    let mut saw_first_peer = false;

    for raw_line in conf_text.trim_start_matches('\u{feff}').lines() {
        // Strip inline `#` or `;` comments
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match hdr.as_str() {
                "interface" => Section::Interface,
                "peer" => {
                    if saw_first_peer {
                        // Only parse the first [Peer] section cleanly
                        Section::Other
                    } else {
                        saw_first_peer = true;
                        Section::Peer
                    }
                }
                _ => Section::Other,
            };
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = val.to_owned(),
                "address" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            addresses.push(p.to_owned());
                        }
                    }
                }
                "dns" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if p.parse::<IpAddr>().is_ok() {
                            dns_servers.push(p.to_owned());
                        }
                    }
                }
                "mtu" => {
                    if let Ok(m) = val.parse::<u16>() {
                        // Cap imported MTU at 1280 (RFC 8200 universal safe WireGuard MTU) to
                        // prevent Path-MTU blackhole freezes on PPPoE/Wi-Fi/CGNAT links during
                        // full-size RDP bitmap bursts. Users can still raise MTU in the UI if needed.
                        mtu = Some(m.clamp(576, 1280));
                    }
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => peer_public_key = val.to_owned(),
                "presharedkey" => preshared_key = val.to_owned(),
                "endpoint" => endpoint = val.to_owned(),
                "allowedips" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            allowed_ips.push(p.to_owned());
                        }
                    }
                }
                "persistentkeepalive" => {
                    if let Ok(secs) = val.parse::<u16>()
                        && secs > 0
                    {
                        persistent_keepalive = Some(secs);
                    }
                }
                _ => {}
            },
            Section::None | Section::Other => {}
        }
    }

    // Validate required fields & cryptographic keys
    let _ = decode_wg_key(&private_key, "Interface.PrivateKey")?;
    let _ = decode_wg_key(&peer_public_key, "Peer.PublicKey")?;
    if !preshared_key.is_empty() {
        let _ = decode_wg_key(&preshared_key, "Peer.PresharedKey")?;
    }
    if endpoint.trim().is_empty() {
        bail!("WireGuard config is missing Peer.Endpoint (e.g. vpn.example.com:51820).");
    }
    let _ = parse_endpoint_host_port(&endpoint)?;

    if addresses.is_empty() {
        bail!("WireGuard config is missing Interface.Address (e.g. 10.66.0.2/32).");
    }
    // Validate at least one parseable IPv4 or IPv6 CIDR
    let parsed_cidrs: Vec<IpCidr> = addresses
        .iter()
        .filter_map(|a| parse_cidr(a).ok())
        .collect();
    if parsed_cidrs.is_empty() {
        bail!(
            "WireGuard Interface.Address has no valid IPv4/IPv6 addresses: {}",
            addresses.join(", ")
        );
    }

    let settings = WireGuardSettings {
        enabled: true,
        saved_tunnel_id: None,
        config_name: config_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "wireguard.conf".to_owned()),
        addresses,
        dns: dns_servers,
        mtu: mtu.unwrap_or(1280),
        peer_public_key,
        endpoint,
        allowed_ips: if allowed_ips.is_empty() {
            vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]
        } else {
            allowed_ips
        },
        persistent_keepalive: persistent_keepalive.unwrap_or(25),
        has_preshared_key: !preshared_key.is_empty(),
    };

    Ok(ParsedWireGuardConf {
        settings,
        secrets: WireGuardSecrets {
            private_key,
            preshared_key,
        },
    })
}

fn parse_endpoint_host_port(endpoint: &str) -> Result<(String, u16)> {
    let raw = endpoint.trim();
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.trim().parse::<u16>().ok())
            .ok_or_else(|| anyhow!("WireGuard Endpoint '{raw}' is missing a valid :port"))?;
        if host.trim().is_empty() {
            bail!("WireGuard Endpoint host is empty.");
        }
        return Ok((host.trim().to_owned(), port));
    }
    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("WireGuard Endpoint '{raw}' must be in host:port format"))?;
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| anyhow!("Invalid WireGuard Endpoint port in '{raw}'"))?;
    if host.trim().is_empty() || port == 0 {
        bail!("Invalid WireGuard Endpoint '{raw}'");
    }
    Ok((host.trim().to_owned(), port))
}

fn parse_cidr(raw: &str) -> Result<IpCidr> {
    let trimmed = raw.trim();
    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), Some(p.trim())),
        None => (trimmed, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("Invalid WireGuard interface IP '{trimmed}'"))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| anyhow!("Invalid IPv4 CIDR prefix '{trimmed}'"))?
                    .min(32),
                None => 32,
            };
            let oct = v4.octets();
            Ok(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::new(oct[0], oct[1], oct[2], oct[3]),
                prefix,
            )))
        }
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| anyhow!("Invalid IPv6 CIDR prefix '{trimmed}'"))?
                    .min(128),
                None => 128,
            };
            Ok(IpCidr::Ipv6(Ipv6Cidr::new(
                Ipv6Address::from_octets(v6.octets()),
                prefix,
            )))
        }
    }
}

fn std_ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
        }
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
    }
}

fn smol_ip_to_std(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
        IpAddress::Ipv6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(v6.octets())),
    }
}

fn next_ephemeral_port() -> u16 {
    let p = NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed);
    if !(49_152..65_000).contains(&p) {
        let seed = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos() as u16))
            % 14_000;
        let fresh = 49_152 + seed;
        NEXT_EPHEMERAL_PORT.store(fresh.wrapping_add(1), Ordering::Relaxed);
        fresh
    } else {
        p
    }
}

// ── In-Process smoltcp Medium::Ip Virtual Device ─────────────────────────────

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(576, 1500),
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VirtualTxToken<'_> {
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

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtualRxToken(pkt), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(32);
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

// ── WireGuard Session Helpers ────────────────────────────────────────────────

struct WgStack {
    udp: UdpSocket,
    peer_ip: IpAddr,
    tunn: Tunn,
    device: VirtualIpDevice,
    iface: Interface,
    has_ipv4: bool,
    has_ipv6: bool,
    start_instant: Instant,
    last_rx_instant: Instant,
    enc_buf: Vec<u8>,
    dec_buf: Vec<u8>,
}

impl WgStack {
    fn smol_now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start_instant.elapsed().as_millis() as i64)
    }

    /// Encrypts and transmits all queued outgoing IP packets from `smoltcp` over UDP.
    async fn flush_tx_to_udp(&mut self) -> Result<()> {
        while let Some(ip_pkt) = self.device.tx_queue.pop_front() {
            let needed = ip_pkt.len() + WG_OVERHEAD_BYTES + 64;
            if self.enc_buf.len() < needed {
                self.enc_buf.resize(needed, 0);
            }
            match self.tunn.encapsulate(&ip_pkt, &mut self.enc_buf) {
                TunnResult::WriteToNetwork(packet) => {
                    self.udp
                        .send(packet)
                        .await
                        .context("WireGuard UDP send failed")?;
                }
                TunnResult::Done => {}
                TunnResult::Err(err) => {
                    debug!(?err, "WireGuard encapsulate warning");
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Feeds one received UDP datagram into `boringtun`, sends any response/queued packets,
    /// and pushes decrypted IP packets into `smoltcp`'s RX queue.
    async fn handle_incoming_udp(&mut self, datagram: &[u8]) -> Result<()> {
        let needed = datagram.len().max(self.device.mtu) + WG_OVERHEAD_BYTES + 256;
        if self.dec_buf.len() < needed {
            self.dec_buf.resize(needed, 0);
        }
        match self
            .tunn
            .decapsulate(Some(self.peer_ip), datagram, &mut self.dec_buf)
        {
            TunnResult::WriteToNetwork(resp) => {
                self.last_rx_instant = Instant::now();
                self.udp
                    .send(resp)
                    .await
                    .context("WireGuard UDP handshake/reply send failed")?;
                // Drain any IP packets queued while waiting for a handshake/rekey!
                loop {
                    match self.tunn.decapsulate(None, &[], &mut self.dec_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            self.udp.send(pkt).await?;
                        }
                        TunnResult::Done => break,
                        TunnResult::Err(err) => {
                            trace!(?err, "WireGuard drain warning");
                            break;
                        }
                        _ => break,
                    }
                }
            }
            TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                self.last_rx_instant = Instant::now();
                self.device.rx_queue.push_back(ip_pkt.to_vec());
            }
            TunnResult::Done => {
                self.last_rx_instant = Instant::now();
            }
            TunnResult::Err(err) => {
                trace!(?err, "Ignored stray/invalid WireGuard UDP packet");
            }
        }
        Ok(())
    }

    /// Forces an immediate WireGuard Noise IK handshake initiation (used after laptop sleep /
    /// wall-clock jumps or prolonged peer silence to probe liveness and rekey cleanly).
    async fn force_handshake_reinit(&mut self) -> Result<()> {
        let mut init_buf = vec![0u8; 256];
        if let TunnResult::WriteToNetwork(init_pkt) =
            self.tunn.format_handshake_initiation(&mut init_buf, true)
        {
            self.udp
                .send(init_pkt)
                .await
                .context("WireGuard UDP handshake re-init send failed")?;
        }
        Ok(())
    }

    /// Runs `boringtun`'s periodic handshake/rekey/keepalive timers.
    async fn tick_wg_timers(&mut self) -> Result<()> {
        match self.tunn.update_timers(&mut self.enc_buf) {
            TunnResult::WriteToNetwork(pkt) => {
                self.udp.send(pkt).await?;
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                bail!("WireGuard tunnel expired — peer stopped responding.");
            }
            TunnResult::Done | TunnResult::Err(_) => {}
            _ => {}
        }
        Ok(())
    }

    async fn connect_and_handshake(
        wg: &WireGuardSettings,
        secrets: &WireGuardSecrets,
        timeout: Duration,
    ) -> Result<(Self, Duration)> {
        let priv_bytes = decode_wg_key(&secrets.private_key, "Interface.PrivateKey")?;
        let peer_bytes = decode_wg_key(&wg.peer_public_key, "Peer.PublicKey")?;
        let psk_bytes = if !secrets.preshared_key.trim().is_empty() {
            Some(decode_wg_key(&secrets.preshared_key, "Peer.PresharedKey")?)
        } else {
            None
        };

        let (ep_host, ep_port) = parse_endpoint_host_port(&wg.endpoint)?;
        let endpoint_addr: SocketAddr = tokio::time::timeout(
            timeout,
            tokio::net::lookup_host((ep_host.as_str(), ep_port)),
        )
        .await
        .map_err(|_| anyhow!("Timed out resolving WireGuard endpoint '{ep_host}:{ep_port}'"))?
        .with_context(|| format!("Could not resolve WireGuard endpoint '{ep_host}:{ep_port}'"))?
        .next()
        .ok_or_else(|| {
            anyhow!("No IP addresses found for WireGuard endpoint '{ep_host}:{ep_port}'")
        })?;

        let domain = if endpoint_addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock2 =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .context("Failed to create UDP socket for WireGuard")?;
        let _ = sock2.set_recv_buffer_size(UDP_SOCKET_BUF_SIZE);
        let _ = sock2.set_send_buffer_size(UDP_SOCKET_BUF_SIZE);
        sock2
            .set_nonblocking(true)
            .context("Failed to set WireGuard UDP socket non-blocking")?;
        let bind_sa: SocketAddr = if endpoint_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        sock2
            .bind(&bind_sa.into())
            .context("Failed to bind local UDP socket for WireGuard")?;
        let std_udp: std::net::UdpSocket = sock2.into();
        let udp = UdpSocket::from_std(std_udp)
            .context("Failed to register WireGuard UDP socket on Tokio runtime")?;
        udp.connect(endpoint_addr).await.with_context(|| {
            format!("Failed to connect UDP socket to WireGuard endpoint {endpoint_addr}")
        })?;

        let keepalive = if wg.persistent_keepalive > 0 {
            Some(wg.persistent_keepalive)
        } else {
            Some(25)
        };
        let tunn_idx = NEXT_TUNN_INDEX.fetch_add(1, Ordering::Relaxed);
        let tunn = Tunn::new(
            StaticSecret::from(priv_bytes),
            PublicKey::from(peer_bytes),
            psk_bytes,
            keepalive,
            tunn_idx,
            None,
        );

        let mtu = usize::from(wg.mtu.clamp(576, 1500));
        let mut device = VirtualIpDevice::new(mtu);
        let start_instant = Instant::now();
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x5A5A_1234, |d| d.as_nanos() as u64);
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = seed;
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_millis(0));

        let mut has_ipv4 = false;
        let mut has_ipv6 = false;
        let mut parsed_cidrs: Vec<IpCidr> = Vec::new();
        for addr_str in &wg.addresses {
            if let Ok(cidr) = parse_cidr(addr_str) {
                match cidr {
                    IpCidr::Ipv4(_) => has_ipv4 = true,
                    IpCidr::Ipv6(_) => has_ipv6 = true,
                }
                parsed_cidrs.push(cidr);
            }
        }
        if parsed_cidrs.is_empty() {
            bail!("WireGuard config has no valid Interface.Address IP.");
        }
        iface.update_ip_addrs(|addrs| {
            for cidr in parsed_cidrs {
                let _ = addrs.push(cidr);
            }
        });
        if has_ipv4 {
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        }
        if has_ipv6 {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        }

        let buf_cap = mtu + WG_OVERHEAD_BYTES + 512;
        let mut stack = Self {
            udp,
            peer_ip: endpoint_addr.ip(),
            tunn,
            device,
            iface,
            has_ipv4,
            has_ipv6,
            start_instant,
            last_rx_instant: Instant::now(),
            enc_buf: vec![0u8; buf_cap],
            dec_buf: vec![0u8; buf_cap],
        };

        // Initiate WireGuard Noise IK handshake immediately & verify peer replies!
        let hs_start = Instant::now();
        let mut init_buf = vec![0u8; 256];
        if let TunnResult::WriteToNetwork(init_pkt) =
            stack.tunn.format_handshake_initiation(&mut init_buf, false)
        {
            stack
                .udp
                .send(init_pkt)
                .await
                .context("Failed to send WireGuard handshake initiation")?;
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut udp_buf = vec![0u8; 65_536];
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        while stack.tunn.time_since_last_handshake().is_none() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!(
                    "WireGuard handshake with {} timed out after {}s (check endpoint, UDP port, and keys).",
                    wg.endpoint.trim(),
                    timeout.as_secs()
                );
            }
            tokio::select! {
                recv_res = stack.udp.recv(&mut udp_buf) => {
                    let n = recv_res.context("WireGuard UDP receive error during handshake")?;
                    stack.handle_incoming_udp(&udp_buf[..n]).await?;
                }
                _ = timer.tick() => {
                    stack.tick_wg_timers().await?;
                }
                _ = tokio::time::sleep(remaining) => {
                    bail!(
                        "WireGuard handshake with {} timed out after {}s (check endpoint, UDP port, and keys).",
                        wg.endpoint.trim(),
                        timeout.as_secs()
                    );
                }
            }
        }

        let hs_rtt = hs_start.elapsed();
        info!(
            endpoint = %endpoint_addr,
            handshake_ms = format!("{:.1}", hs_rtt.as_secs_f64() * 1000.0),
            "WireGuard Noise IK handshake established"
        );
        Ok((stack, hs_rtt))
    }

    /// Resolves `target_host` to an `IpAddr`, preferring in-tunnel DNS from `[Interface] DNS`
    /// so internal VPN hostnames resolve with zero DNS leaks, then falling back to OS DNS.
    async fn resolve_target_ip(
        &mut self,
        wg: &WireGuardSettings,
        target_host: &str,
        target_port: u16,
    ) -> Result<IpAddr> {
        let host = target_host.trim();
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ip.is_ipv4() && !self.has_ipv4 {
                bail!(
                    "Target {ip} is IPv4, but this WireGuard config only has an IPv6 Interface.Address."
                );
            }
            if ip.is_ipv6() && !self.has_ipv6 {
                bail!(
                    "Target {ip} is IPv6, but this WireGuard config only has an IPv4 Interface.Address."
                );
            }
            return Ok(ip);
        }

        // Try in-tunnel DNS first when configured in the WireGuard `.conf`
        let dns_ips: Vec<IpAddress> = wg
            .dns
            .iter()
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .filter(|ip| (ip.is_ipv4() && self.has_ipv4) || (ip.is_ipv6() && self.has_ipv6))
            .map(std_ip_to_smol)
            .take(4)
            .collect();

        if !dns_ips.is_empty()
            && let Some(resolved) = self.resolve_via_tunnel_dns(&dns_ips, host).await
        {
            debug!(%host, %resolved, "Resolved RDP target via WireGuard in-tunnel DNS");
            return Ok(resolved);
        }

        // Fallback to OS DNS filtered to the WireGuard interface's IP family
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, target_port))
            .await
            .with_context(|| format!("Could not resolve remote computer '{host}'"))?
            .collect();
        if let Some(addr) = addrs
            .iter()
            .find(|a| (a.is_ipv4() && self.has_ipv4) || (a.is_ipv6() && self.has_ipv6))
        {
            return Ok(addr.ip());
        }
        bail!(
            "Resolved '{host}', but none of its IP addresses match the WireGuard interface IP family."
        );
    }

    async fn resolve_via_tunnel_dns(
        &mut self,
        servers: &[IpAddress],
        host: &str,
    ) -> Option<IpAddr> {
        let query_type = if self.has_ipv4 {
            DnsQueryType::A
        } else {
            DnsQueryType::Aaaa
        };

        let mut sockets = SocketSet::new(vec![]);
        let dns_sock = dns::Socket::new(servers, vec![None, None]);
        let dns_handle = sockets.add(dns_sock);

        let qh = {
            let sock = sockets.get_mut::<dns::Socket>(dns_handle);
            sock.start_query(self.iface.context(), host, query_type)
                .ok()?
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let mut udp_buf = vec![0u8; 65_536];

        loop {
            let now = self.smol_now();
            self.iface.poll(now, &mut self.device, &mut sockets);
            if self.flush_tx_to_udp().await.is_err() {
                return None;
            }

            {
                let sock = sockets.get_mut::<dns::Socket>(dns_handle);
                match sock.get_query_result(qh) {
                    Ok(results) => {
                        return results.first().copied().map(smol_ip_to_std);
                    }
                    Err(dns::GetQueryResultError::Failed) => return None,
                    Err(dns::GetQueryResultError::Pending) => {}
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let delay = self
                .iface
                .poll_delay(now, &sockets)
                .map(|d| Duration::from_millis(d.total_millis()))
                .unwrap_or(Duration::from_millis(50))
                .min(Duration::from_millis(100))
                .min(remaining);

            tokio::select! {
                recv_res = self.udp.recv(&mut udp_buf) => {
                    if let Ok(n) = recv_res {
                        let _ = self.handle_incoming_udp(&udp_buf[..n]).await;
                    }
                }
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

/// Probes WireGuard handshake latency and, when `target_host` is non-empty, tests opening a real
/// TCP connection to `target_host:target_port` inside the WireGuard tunnel.
pub async fn probe_wireguard_tunnel(
    wg: &WireGuardSettings,
    secrets: &WireGuardSecrets,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(Duration, Option<Duration>)> {
    let (mut stack, hs_rtt) = WgStack::connect_and_handshake(wg, secrets, timeout).await?;
    let target = target_host.trim();
    if target.is_empty() {
        return Ok((hs_rtt, None));
    }

    let tcp_start = Instant::now();
    let target_ip = stack.resolve_target_ip(wg, target, target_port).await?;

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    tcp_sock.set_nagle_enabled(false);
    let tcp_handle = sockets.add(tcp_sock);

    let local_port = next_ephemeral_port();
    {
        let sock = sockets.get_mut::<tcp::Socket>(tcp_handle);
        sock.connect(
            stack.iface.context(),
            (std_ip_to_smol(target_ip), target_port),
            local_port,
        )
        .map_err(|e| anyhow!("WireGuard TCP connect error: {e:?}"))?;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut udp_buf = vec![0u8; 65_536];

    loop {
        let now = stack.smol_now();
        stack.iface.poll(now, &mut stack.device, &mut sockets);
        stack.flush_tx_to_udp().await?;

        let state = sockets.get::<tcp::Socket>(tcp_handle).state();
        match state {
            TcpState::Established => {
                sockets.get_mut::<tcp::Socket>(tcp_handle).close();
                let now2 = stack.smol_now();
                stack.iface.poll(now2, &mut stack.device, &mut sockets);
                let _ = stack.flush_tx_to_udp().await;
                return Ok((hs_rtt, Some(tcp_start.elapsed())));
            }
            TcpState::Closed | TcpState::TimeWait | TcpState::CloseWait => {
                bail!(
                    "WireGuard handshake succeeded ({:.0} ms), but {target_ip}:{target_port} refused the connection.",
                    hs_rtt.as_secs_f64() * 1000.0
                );
            }
            _ => {}
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "WireGuard handshake succeeded ({:.0} ms), but TCP connect to {target_ip}:{target_port} timed out.",
                hs_rtt.as_secs_f64() * 1000.0
            );
        }
        let delay = stack
            .iface
            .poll_delay(now, &sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
            .unwrap_or(Duration::from_millis(50))
            .min(Duration::from_millis(100))
            .min(remaining);

        tokio::select! {
            recv_res = stack.udp.recv(&mut udp_buf) => {
                let n = recv_res.context("WireGuard UDP receive error")?;
                stack.handle_incoming_udp(&udp_buf[..n]).await?;
            }
            _ = tokio::time::sleep(delay) => {
                stack.tick_wg_timers().await?;
            }
        }
    }
}

/// Bridges one local loopback TCP socket (`IronRDP`) bidirectionally over a live userspace
/// WireGuard + `smoltcp` TCP tunnel to `(target_host, target_port)`.
///
/// Uses strictly non-blocking full-duplex I/O (`try_read` / `try_write` + `readable()` /
/// `writable()`) so bursts in either direction can NEVER deadlock the WireGuard UDP pump,
/// TCP ACKs, or BoringTun key-rotation timers.
async fn bridge_tcp_over_wireguard(
    local_stream: &mut TcpStream,
    wg: WireGuardSettings,
    secrets: WireGuardSecrets,
    target_host: String,
    target_port: u16,
    timeout: Duration,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let (mut stack, _hs_rtt) = WgStack::connect_and_handshake(&wg, &secrets, timeout).await?;
    let target_ip = stack
        .resolve_target_ip(&wg, &target_host, target_port)
        .await?;

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
        tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
    );
    tcp_sock.set_nagle_enabled(false);
    // CUBIC congestion control + immediate ACKs prevent UDP bursts from overflowing router/peer
    // buffers while keeping RDP throughput smooth even over lossy real-world internet links!
    tcp_sock.set_congestion_control(tcp::CongestionControl::Cubic);
    tcp_sock.set_ack_delay(None);
    tcp_sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(15)));
    let tcp_handle = sockets.add(tcp_sock);

    let local_port = next_ephemeral_port();
    {
        let sock = sockets.get_mut::<tcp::Socket>(tcp_handle);
        sock.connect(
            stack.iface.context(),
            (std_ip_to_smol(target_ip), target_port),
            local_port,
        )
        .map_err(|e| anyhow!("Failed to initiate TCP socket inside WireGuard: {e:?}"))?;
    }

    let connect_deadline = tokio::time::Instant::now() + timeout;
    let mut ever_established = false;
    let mut local_eof = false;

    let mut udp_in_buf = vec![0u8; 65_536];
    let mut local_in_buf = vec![0u8; 64 * 1024];
    let mut wg_out_chunk = vec![0u8; 64 * 1024];

    // Non-blocking outbound buffers in both directions (zero chance of full-duplex deadlock!)
    let mut pending_to_wg: Vec<u8> = Vec::new();
    let mut pending_to_wg_off: usize = 0;
    let mut pending_to_local: VecDeque<u8> = VecDeque::with_capacity(64 * 1024);

    // Independent 250ms WireGuard timer tick so keepalives & 120s Noise rekeys never starve,
    // plus wall-clock jump / sleep & dead-peer detection so Wi-Fi switches recover cleanly.
    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut zero_delay_bursts: u8 = 0;
    let mut last_wall_time = SystemTime::now();
    let mut forced_rekey_at: Option<Instant> = None;

    loop {
        // 1. Poll smoltcp state machine and push all generated IP packets into WireGuard UDP
        let now = stack.smol_now();
        stack.iface.poll(now, &mut stack.device, &mut sockets);
        stack.flush_tx_to_udp().await?;

        // 2. Drain decrypted RDP bytes from smoltcp -> non-blocking `pending_to_local` queue
        let mut drained_from_wg = false;
        while pending_to_local.len() < LOCAL_TX_HIGH_WATER {
            let sock = sockets.get_mut::<tcp::Socket>(tcp_handle);
            if sock.state() == TcpState::Established {
                ever_established = true;
            }
            if !sock.can_recv() {
                break;
            }
            match sock.recv_slice(&mut wg_out_chunk) {
                Ok(n) if n > 0 => {
                    pending_to_local.extend(&wg_out_chunk[..n]);
                    drained_from_wg = true;
                }
                _ => break,
            }
        }

        // 3. Non-blocking write of `pending_to_local` -> IronRDP loopback socket (NEVER awaits!)
        let mut local_write_closed = false;
        while !pending_to_local.is_empty() {
            let (front, _) = pending_to_local.as_slices();
            if front.is_empty() {
                pending_to_local.make_contiguous();
                continue;
            }
            match local_stream.try_write(front) {
                Ok(0) => {
                    local_write_closed = true;
                    break;
                }
                Ok(n) => {
                    pending_to_local.drain(..n);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    break;
                }
                Err(_) => {
                    local_write_closed = true;
                    break;
                }
            }
        }
        if local_write_closed {
            break;
        }

        // 4. Flush any pending local IronRDP bytes -> smoltcp TCP socket
        let mut fed_to_wg = false;
        if pending_to_wg_off < pending_to_wg.len() {
            let sock = sockets.get_mut::<tcp::Socket>(tcp_handle);
            if sock.can_send()
                && let Ok(sent) = sock.send_slice(&pending_to_wg[pending_to_wg_off..])
                && sent > 0
            {
                pending_to_wg_off += sent;
                fed_to_wg = true;
                if pending_to_wg_off >= pending_to_wg.len() {
                    pending_to_wg.clear();
                    pending_to_wg_off = 0;
                }
            }
        }

        // Re-poll smoltcp right away whenever RX window opened or TX bytes were queued
        if drained_from_wg || fed_to_wg {
            let now2 = stack.smol_now();
            stack.iface.poll(now2, &mut stack.device, &mut sockets);
            stack.flush_tx_to_udp().await?;
        }

        // 5. Inspect TCP connection lifecycle
        let (tcp_state, can_send_now) = {
            let sock = sockets.get::<tcp::Socket>(tcp_handle);
            (sock.state(), sock.can_send())
        };
        match tcp_state {
            TcpState::Closed | TcpState::TimeWait => {
                if !ever_established {
                    bail!(
                        "Remote host {target_ip}:{target_port} refused or closed the connection over WireGuard."
                    );
                }
                if pending_to_local.is_empty() {
                    break;
                }
            }
            TcpState::CloseWait if pending_to_local.is_empty() => {
                let _ = local_stream.shutdown().await;
                break;
            }
            _ => {}
        }

        if !ever_established && tokio::time::Instant::now() >= connect_deadline {
            bail!("Timed out connecting to {target_ip}:{target_port} over WireGuard tunnel.");
        }

        // Compute optimal next wake delay from smoltcp timers (zero busy spinning!)
        let raw_delay = stack.iface.poll_delay(stack.smol_now(), &sockets);
        if raw_delay == Some(smoltcp::time::Duration::ZERO) && zero_delay_bursts < 8 {
            zero_delay_bursts += 1;
            tokio::task::yield_now().await;
            continue;
        }
        zero_delay_bursts = 0;
        let smol_delay = raw_delay
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(150));

        let want_write_local = !pending_to_local.is_empty();
        let want_read_local = !local_eof
            && ever_established
            && can_send_now
            && pending_to_wg_off >= pending_to_wg.len();

        tokio::select! {
            biased;
            _ = &mut shutdown_rx => {
                break;
            }
            // Always prioritize draining incoming WireGuard UDP bursts so OS recv buffers never drop!
            recv_res = stack.udp.recv(&mut udp_in_buf) => {
                let n = recv_res.context("WireGuard UDP receive error")?;
                stack.handle_incoming_udp(&udp_in_buf[..n]).await?;
                // Batch-drain up to MAX_UDP_BATCH immediately-ready UDP packets in one turn
                for _ in 1..MAX_UDP_BATCH {
                    match stack.udp.try_recv(&mut udp_in_buf) {
                        Ok(m) => {
                            stack.handle_incoming_udp(&udp_in_buf[..m]).await?;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => return Err(err).context("WireGuard UDP batch receive error"),
                    }
                }
            }
            write_ready = local_stream.writable(), if want_write_local => {
                if write_ready.is_err() {
                    break;
                }
            }
            read_ready = local_stream.readable(), if want_read_local => {
                match read_ready {
                    Ok(()) => {
                        match local_stream.try_read(&mut local_in_buf) {
                            Ok(0) => {
                                local_eof = true;
                                sockets.get_mut::<tcp::Socket>(tcp_handle).close();
                            }
                            Ok(n) => {
                                let sock = sockets.get_mut::<tcp::Socket>(tcp_handle);
                                if let Ok(sent) = sock.send_slice(&local_in_buf[..n]) {
                                    if sent < n {
                                        pending_to_wg.clear();
                                        pending_to_wg.extend_from_slice(&local_in_buf[sent..n]);
                                        pending_to_wg_off = 0;
                                    }
                                } else {
                                    pending_to_wg.clear();
                                    pending_to_wg.extend_from_slice(&local_in_buf[..n]);
                                    pending_to_wg_off = 0;
                                }
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                local_eof = true;
                                sockets.get_mut::<tcp::Socket>(tcp_handle).close();
                            }
                        }
                    }
                    Err(_) => {
                        local_eof = true;
                        sockets.get_mut::<tcp::Socket>(tcp_handle).close();
                    }
                }
            }
            _ = wg_timer.tick() => {
                let now_wall = SystemTime::now();
                let wall_jump = now_wall
                    .duration_since(last_wall_time)
                    .unwrap_or(Duration::ZERO);
                last_wall_time = now_wall;

                if wall_jump >= Duration::from_secs(8) && ever_established {
                    info!(
                        sleep_secs = wall_jump.as_secs(),
                        "System sleep or clock jump detected — re-probing WireGuard peer"
                    );
                    if let Err(err) = stack.force_handshake_reinit().await {
                        bail!(
                            "WireGuard network interface changed after sleep ({err:#}) — reconnecting."
                        );
                    }
                    forced_rekey_at = Some(Instant::now());
                }

                if let Some(rekey_t) = forced_rekey_at {
                    if stack.last_rx_instant >= rekey_t {
                        forced_rekey_at = None;
                    } else if rekey_t.elapsed() >= Duration::from_secs(6) {
                        bail!(
                            "WireGuard peer unreachable after network drop or sleep — reconnecting with a fresh tunnel."
                        );
                    }
                } else if ever_established
                    && stack.last_rx_instant.elapsed() >= Duration::from_secs(40)
                {
                    debug!("WireGuard peer silent for 40s — sending handshake probe");
                    if let Err(err) = stack.force_handshake_reinit().await {
                        bail!("WireGuard UDP probe failed ({err:#}) — reconnecting.");
                    }
                    forced_rekey_at = Some(Instant::now());
                }

                stack.tick_wg_timers().await?;
            }
            _ = tokio::time::sleep(smol_delay) => {}
        }
    }

    // Best-effort graceful TCP FIN over WireGuard before exiting
    sockets.get_mut::<tcp::Socket>(tcp_handle).close();
    let now_end = stack.smol_now();
    stack.iface.poll(now_end, &mut stack.device, &mut sockets);
    let _ = stack.flush_tx_to_udp().await;
    let _ = local_stream.shutdown().await;
    Ok(())
}

/// Per-session local loopback TCP listener (`127.0.0.1:<ephemeral_port>`) that transparently
/// tunnels IronRDP's connection through a pure-Rust userspace WireGuard tunnel.
///
/// Shuts down cleanly as soon as it is dropped (zero leftover sockets, zero OS VPN changes).
pub struct LocalWireGuardTunnel {
    local_addr: SocketAddr,
    last_error: Arc<Mutex<Option<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LocalWireGuardTunnel {
    pub fn start(
        rt_handle: &tokio::runtime::Handle,
        wg: WireGuardSettings,
        secrets: WireGuardSecrets,
        target_host: String,
        target_port: u16,
        timeout: Duration,
    ) -> Result<Self> {
        // Validate keys and config eagerly so bad configs fail fast with a crisp error
        let _ = decode_wg_key(&secrets.private_key, "Interface.PrivateKey")?;
        let _ = decode_wg_key(&wg.peer_public_key, "Peer.PublicKey")?;
        if !secrets.preshared_key.trim().is_empty() {
            let _ = decode_wg_key(&secrets.preshared_key, "Peer.PresharedKey")?;
        }
        let _ = parse_endpoint_host_port(&wg.endpoint)?;

        let std_listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .context("failed to bind local loopback WireGuard tunnel")?;
        std_listener
            .set_nonblocking(true)
            .context("failed to set loopback WireGuard tunnel non-blocking")?;
        let local_addr = std_listener.local_addr()?;

        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let err_slot = Arc::clone(&last_error);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let _enter = rt_handle.enter();
        let listener = TcpListener::from_std(std_listener)
            .context("failed to register WireGuard loopback listener on Tokio runtime")?;

        info!(
            %local_addr,
            wg_config = %wg.config_name,
            wg_endpoint = %wg.endpoint,
            target = %format!("{target_host}:{target_port}"),
            "Started pure-Rust userspace WireGuard tunnel"
        );

        rt_handle.spawn(async move {
            let mut active_bridge_cancels: Vec<oneshot::Sender<()>> = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!(%local_addr, "Local WireGuard tunnel shutting down");
                        for cancel in active_bridge_cancels.drain(..) {
                            let _ = cancel.send(());
                        }
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut local_stream, _peer)) = accepted else {
                            break;
                        };
                        let _ = local_stream.set_nodelay(true);
                        let wg_clone = wg.clone();
                        let sec_clone = secrets.clone();
                        let th = target_host.clone();
                        let err_out = Arc::clone(&err_slot);
                        let (bridge_cancel_tx, bridge_cancel_rx) = oneshot::channel::<()>();
                        active_bridge_cancels.push(bridge_cancel_tx);

                        tokio::spawn(async move {
                            if let Err(err) = bridge_tcp_over_wireguard(
                                &mut local_stream,
                                wg_clone,
                                sec_clone,
                                th,
                                target_port,
                                timeout,
                                bridge_cancel_rx,
                            )
                            .await
                            {
                                let msg = format!("{err:#}");
                                warn!(error = %msg, "WireGuard tunnel bridge error");
                                // Populate error slot BEFORE closing `local_stream` so IronRDP
                                // always sees the exact WireGuard error instead of bare EOF!
                                if let Ok(mut g) = err_out.lock() {
                                    *g = Some(msg);
                                }
                            }
                            let _ = local_stream.shutdown().await;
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

impl Drop for LocalWireGuardTunnel {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn parses_standard_wireguard_conf_with_comments_ipv4_ipv6_and_psk() {
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);

        let conf = format!(
            "# Mullvad-style WireGuard config\n\
             [Interface]\n\
             PrivateKey = {priv_b64} # keep secret\n\
             Address = 10.66.0.2/32, fc00:bbbb:bbbb:bb01::2/128\n\
             DNS = 10.64.0.1, 1.1.1.1\n\
             MTU = 1380\n\
             \n\
             [Peer]\n\
             PublicKey = {pub_b64}\n\
             PresharedKey = {psk_b64}\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = vpn.example.net:51820\n\
             PersistentKeepalive = 20\n"
        );

        let parsed = parse_wireguard_conf(&conf, Some("us-nyc.conf".into())).unwrap();
        assert!(parsed.settings.enabled);
        assert_eq!(parsed.settings.config_name, "us-nyc.conf");

        // Also ensure Windows UTF-8 BOM prefixed .conf files parse identically
        let bom_conf = format!("\u{feff}{conf}");
        let parsed_bom = parse_wireguard_conf(&bom_conf, Some("bom.conf".into())).unwrap();
        assert_eq!(parsed_bom.settings.endpoint, "vpn.example.net:51820");
        assert_eq!(parsed_bom.secrets.private_key, priv_b64);
        assert_eq!(
            parsed.settings.addresses,
            vec!["10.66.0.2/32", "fc00:bbbb:bbbb:bb01::2/128"]
        );
        assert_eq!(parsed.settings.dns, vec!["10.64.0.1", "1.1.1.1"]);
        assert_eq!(parsed.settings.mtu, 1280);
        assert_eq!(parsed.settings.peer_public_key, pub_b64);
        assert_eq!(parsed.settings.endpoint, "vpn.example.net:51820");
        assert_eq!(parsed.settings.persistent_keepalive, 20);
        assert!(parsed.settings.has_preshared_key);
        assert_eq!(parsed.secrets.private_key, priv_b64);
        assert_eq!(parsed.secrets.preshared_key, psk_b64);
        assert!(derive_public_key_b64(&parsed.secrets.private_key).is_ok());
    }

    #[test]
    fn rejects_invalid_wireguard_conf_missing_endpoint_or_bad_key() {
        let bad_key = "[Interface]\nPrivateKey = not-a-key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = also-bad\nEndpoint = 1.2.3.4:51820\n";
        assert!(parse_wireguard_conf(bad_key, None).is_err());

        let priv_b64 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let missing_ep = format!(
            "[Interface]\nPrivateKey = {priv_b64}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pub_b64}\n"
        );
        assert!(parse_wireguard_conf(&missing_ep, None).is_err());
    }

    #[test]
    fn high_throughput_bidirectional_stream_never_stalls_over_wireguard() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Spawn a pure-Rust WireGuard peer echo server echoing every byte back inside 10.98.0.1:4444
            let client_priv = [0x41u8; 32];
            let client_pub = *PublicKey::from(&StaticSecret::from(client_priv)).as_bytes();
            let server_priv = [0x52u8; 32];
            let server_pub = *PublicKey::from(&StaticSecret::from(server_priv)).as_bytes();

            let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let srv_udp_addr = srv_udp.local_addr().unwrap();
            let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

            tokio::spawn(async move {
                let mut tunn = Tunn::new(
                    StaticSecret::from(server_priv),
                    PublicKey::from(client_pub),
                    None,
                    None,
                    200,
                    None,
                );
                let mut dev = VirtualIpDevice::new(1280);
                let start = Instant::now();
                let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
                cfg.random_seed = 0xBEEF_1234;
                let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
                iface.update_ip_addrs(|a| {
                    let _ = a.push(IpCidr::Ipv4(Ipv4Cidr::new(
                        Ipv4Address::new(10, 98, 0, 1),
                        24,
                    )));
                });
                let _ = iface
                    .routes_mut()
                    .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

                let mut sockets = SocketSet::new(vec![]);
                let mut sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
                );
                sock.set_nagle_enabled(false);
                sock.set_congestion_control(tcp::CongestionControl::Cubic);
                sock.set_ack_delay(None);
                sock.listen(4444).unwrap();
                let h = sockets.add(sock);

                let mut peer_addr: Option<SocketAddr> = None;
                let mut udp_buf = vec![0u8; 65_536];
                let mut enc = vec![0u8; 4096];
                let mut dec = vec![0u8; 4096];
                let mut echo_q: VecDeque<u8> = VecDeque::new();
                let mut tmp = vec![0u8; 64 * 1024];

                loop {
                    let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                    iface.poll(now, &mut dev, &mut sockets);
                    {
                        let s = sockets.get_mut::<tcp::Socket>(h);
                        while s.can_recv() && echo_q.len() < 512 * 1024 {
                            match s.recv_slice(&mut tmp) {
                                Ok(n) if n > 0 => echo_q.extend(&tmp[..n]),
                                _ => break,
                            }
                        }
                        while s.can_send() && !echo_q.is_empty() {
                            let (front, _) = echo_q.as_slices();
                            if front.is_empty() {
                                echo_q.make_contiguous();
                                continue;
                            }
                            match s.send_slice(front) {
                                Ok(n) if n > 0 => {
                                    echo_q.drain(..n);
                                }
                                _ => break,
                            }
                        }
                    }
                    let now2 = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                    iface.poll(now2, &mut dev, &mut sockets);
                    if let Some(peer) = peer_addr {
                        while let Some(ip) = dev.tx_queue.pop_front() {
                            if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&ip, &mut enc) {
                                let _ = srv_udp.send_to(p, peer).await;
                            }
                        }
                    }
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        res = srv_udp.recv_from(&mut udp_buf) => {
                            if let Ok((n, from)) = res {
                                peer_addr = Some(from);
                                match tunn.decapsulate(Some(from.ip()), &udp_buf[..n], &mut dec) {
                                    TunnResult::WriteToNetwork(r) => {
                                        let _ = srv_udp.send_to(r, from).await;
                                        while let TunnResult::WriteToNetwork(q) =
                                            tunn.decapsulate(None, &[], &mut dec)
                                        {
                                            let _ = srv_udp.send_to(q, from).await;
                                        }
                                    }
                                    TunnResult::WriteToTunnelV4(ip, _)
                                    | TunnResult::WriteToTunnelV6(ip, _) => {
                                        dev.rx_queue.push_back(ip.to_vec());
                                    }
                                    _ => {}
                                }
                                for _ in 1..64 {
                                    match srv_udp.try_recv_from(&mut udp_buf) {
                                        Ok((m, f2)) => {
                                            peer_addr = Some(f2);
                                            if let TunnResult::WriteToTunnelV4(ip, _)
                                                | TunnResult::WriteToTunnelV6(ip, _) =
                                                tunn.decapsulate(Some(f2.ip()), &udp_buf[..m], &mut dec)
                                            {
                                                dev.rx_queue.push_back(ip.to_vec());
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                }
            });

            let b64 = base64::engine::general_purpose::STANDARD;
            let conf = format!(
                "[Interface]\nPrivateKey = {}\nAddress = 10.98.0.2/24\nMTU = 1280\n[Peer]\nPublicKey = {}\nEndpoint = {}\n",
                b64.encode(client_priv),
                b64.encode(server_pub),
                srv_udp_addr
            );
            let parsed = parse_wireguard_conf(&conf, None).unwrap();
            let tunnel = LocalWireGuardTunnel::start(
                &tokio::runtime::Handle::current(),
                parsed.settings,
                parsed.secrets,
                "10.98.0.1".into(),
                4444,
                Duration::from_secs(5),
            )
            .unwrap();

            // Blast 1.5 MB full-duplex simultaneously (read & write concurrently like high-FPS RDP!)
            let stream = TcpStream::connect(tunnel.local_addr()).await.unwrap();
            let (mut rd, mut wr) = stream.into_split();
            let payload: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();

            let written_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let read_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let w_cnt = Arc::clone(&written_cnt);
            let r_cnt = Arc::clone(&read_cnt);

            let writer = tokio::spawn(async move {
                for chunk in payload.chunks(32 * 1024) {
                    wr.write_all(chunk).await.unwrap();
                    w_cnt.fetch_add(chunk.len(), Ordering::Relaxed);
                }
                wr.flush().await.unwrap();
            });
            let reader = tokio::spawn(async move {
                let mut got = vec![0u8; expected.len()];
                let mut off = 0;
                while off < got.len() {
                    let n = rd.read(&mut got[off..]).await.unwrap();
                    assert!(n > 0, "unexpected EOF at {off}");
                    off += n;
                    r_cnt.store(off, Ordering::Relaxed);
                }
                assert_eq!(got, expected);
            });

            if tokio::time::timeout(Duration::from_secs(6), async {
                writer.await.unwrap();
                reader.await.unwrap();
            })
            .await
            .is_err()
            {
                let err = tunnel.error_slot().lock().unwrap().clone();
                panic!(
                    "STALLED: written={} / {}, read={} / {}, wg_err={:?}",
                    written_cnt.load(Ordering::Relaxed),
                    1536 * 1024,
                    read_cnt.load(Ordering::Relaxed),
                    1536 * 1024,
                    err
                );
            }

            drop(tunnel);
            let _ = stop_tx.send(());
        });
    }
}
