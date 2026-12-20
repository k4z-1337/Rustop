use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// Parses a MAC address (`AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF`, or `AABBCCDDEEFF`).
pub fn parse_mac(mac: &str) -> Result<[u8; 6]> {
    let cleaned: String = mac
        .trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if cleaned.len() != 12 {
        bail!("invalid MAC address '{mac}': expected 12 hex digits");
    }
    let mut bytes = [0u8; 6];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let pair = &cleaned[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .with_context(|| format!("invalid hex byte '{pair}' in MAC address '{mac}'"))?;
    }
    Ok(bytes)
}

/// Builds a standard 102-byte Wake-on-LAN magic packet (6x 0xFF followed by 16x MAC).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0xFFu8; 102];
    for chunk in packet[6..].chunks_exact_mut(6) {
        chunk.copy_from_slice(&mac);
    }
    packet
}

/// Sends a Wake-on-LAN magic packet over UDP broadcast (`255.255.255.255:9`).
pub fn send_wake_on_lan(mac_str: &str) -> Result<()> {
    let mac = parse_mac(mac_str)?;
    let packet = build_magic_packet(mac);
    let socket = UdpSocket::bind("0.0.0.0:0").context("failed to bind UDP socket for WoL")?;
    socket
        .set_broadcast(true)
        .context("failed to enable UDP broadcast for WoL")?;
    socket
        .send_to(&packet, "255.255.255.255:9")
        .context("failed to send Wake-on-LAN broadcast packet")?;
    Ok(())
}

/// Probes TCP reachability and measures handshake round-trip time to an RDP server.
pub fn probe_tcp_latency(host: &str, port: u16, timeout: Duration) -> Result<Duration> {
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .with_context(|| format!("could not resolve '{target}'"))?
        .collect();
    if addrs.is_empty() {
        bail!("no DNS addresses returned for '{target}'");
    }

    let mut last_err = None;
    for addr in addrs {
        let started = Instant::now();
        match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(_stream) => return Ok(started.elapsed()),
            Err(err) => last_err = Some(err),
        }
    }
    Err(anyhow::anyhow!(
        "could not connect to {target}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_formats_and_builds_valid_magic_packet() {
        let mac1 = parse_mac("AA:BB:CC:DD:EE:FF").unwrap();
        let mac2 = parse_mac("aa-bb-cc-dd-ee-ff").unwrap();
        let mac3 = parse_mac("AABBCCDDEEFF").unwrap();
        assert_eq!(mac1, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(mac1, mac2);
        assert_eq!(mac1, mac3);

        let pkt = build_magic_packet(mac1);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            let offset = 6 + i * 6;
            assert_eq!(&pkt[offset..offset + 6], &mac1);
        }

        assert!(parse_mac("invalid").is_err());
    }

    #[test]
    fn tcp_probe_measures_local_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let rtt = probe_tcp_latency("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        assert!(rtt < Duration::from_secs(2));
        let _ = handle.join();
    }
}
