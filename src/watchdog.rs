//! Live Server Online / Latency Probes & "Wait for Reboot" Watchdog.
//!
//! - Non-intrusive background TCP reachability checks displaying crisp `● 12ms` / `● offline`
//!   badges beside saved profiles and inside the Quick-Switch palette.
//! - "Wait for Reboot" watchdog that polls port 3389 (direct TCP, WireGuard, or SSH bastion)
//!   every 3 seconds after a remote Windows reboot or Wake-on-LAN and notifies Rustop the instant
//!   the server comes back online so it can auto-reconnect immediately.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::profile::ConnectionProfile;
use crate::ssh_tunnel::{SshJumpSecrets, probe_ssh_tunnel};
use crate::wireguard::{WireGuardSecrets, probe_wireguard_tunnel};
use crate::wol::probe_tcp_latency;

/// Live reachability status for a saved profile shown as a tiny green/red badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnlineStatus {
    Checking,
    Online(u32),
    Offline,
}

/// Message emitted when a background online probe finishes.
#[derive(Debug, Clone, Copy)]
pub struct ProbeUpdate {
    pub profile_id: Uuid,
    pub status: OnlineStatus,
}

/// Active "Wait for Reboot" watchdog tracking a remote machine coming back online.
pub struct RebootWatchdog {
    pub target_label: String,
    pub session_id: Option<Uuid>,
    pub profile: ConnectionProfile,
    pub started_at: Instant,
    cancel: Arc<AtomicBool>,
}

/// Event sent when the watched host finally accepts TCP/RDP connections again.
pub struct RebootReadyEvent {
    pub session_id: Option<Uuid>,
    pub profile: ConnectionProfile,
    pub rtt_ms: u32,
}

impl RebootWatchdog {
    /// Spawns a background poller checking reachability every 3 seconds until the host comes
    /// online (via direct TCP, WireGuard tunnel, or SSH jump host) or is cancelled.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        rt_handle: &tokio::runtime::Handle,
        session_id: Option<Uuid>,
        profile: ConnectionProfile,
        target_label: String,
        wg_secrets: WireGuardSecrets,
        ssh_secrets: SshJumpSecrets,
        tx: mpsc::Sender<RebootReadyEvent>,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let prof_bg = profile.clone();

        rt_handle.spawn(async move {
            let (host, port) = prof_bg.general.resolved_host_port();
            if host.is_empty() {
                return;
            }
            // Give a rebooting machine a 3-second grace window before the first probe
            tokio::time::sleep(Duration::from_secs(3)).await;

            while !cancel_bg.load(Ordering::Relaxed) {
                let probe_ok: Option<u32> = if prof_bg.advanced.wireguard.is_active()
                    && !wg_secrets.private_key.trim().is_empty()
                {
                    match probe_wireguard_tunnel(
                        &prof_bg.advanced.wireguard,
                        &wg_secrets,
                        &host,
                        port,
                        Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok((_, Some(tcp_rtt))) => {
                            Some((tcp_rtt.as_secs_f64() * 1000.0).round() as u32)
                        }
                        _ => None,
                    }
                } else if prof_bg.advanced.ssh_jump.is_active() {
                    match probe_ssh_tunnel(
                        &prof_bg.advanced.ssh_jump,
                        &ssh_secrets,
                        &host,
                        port,
                        Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok((_, Some(fwd_rtt))) => {
                            Some((fwd_rtt.as_secs_f64() * 1000.0).round() as u32)
                        }
                        _ => None,
                    }
                } else {
                    let h = host.clone();
                    match tokio::task::spawn_blocking(move || {
                        probe_tcp_latency(&h, port, Duration::from_secs(2))
                    })
                    .await
                    {
                        Ok(Ok(rtt)) => Some((rtt.as_secs_f64() * 1000.0).round() as u32),
                        _ => None,
                    }
                };

                if cancel_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(rtt_ms) = probe_ok {
                    let _ = tx.send(RebootReadyEvent {
                        session_id,
                        profile: prof_bg,
                        rtt_ms,
                    });
                    repaint();
                    break;
                }

                // Wait 3s between probes while waking promptly on cancellation
                for _ in 0..12 {
                    if cancel_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        });

        Self {
            target_label,
            session_id,
            profile,
            started_at: Instant::now(),
            cancel,
        }
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl Drop for RebootWatchdog {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Spawns lightweight parallel TCP latency probes (direct non-tunneled profiles only, capped to
/// avoid unnecessary VPN/SSH churn) and streams results back via `tx`.
pub fn spawn_profile_status_probes(
    rt_handle: &tokio::runtime::Handle,
    profiles: Vec<ConnectionProfile>,
    tx: mpsc::Sender<ProbeUpdate>,
    repaint: Arc<dyn Fn() + Send + Sync>,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(6));
    for prof in profiles {
        // Only auto-probe direct TCP endpoints (skip WireGuard/SSH-only hosts to avoid spamming handshakes)
        if prof.advanced.wireguard.is_active() || prof.advanced.ssh_jump.is_active() {
            continue;
        }
        let (host, port) = prof.general.resolved_host_port();
        if host.is_empty() {
            continue;
        }
        let id = prof.id;
        let tx_c = tx.clone();
        let rep = Arc::clone(&repaint);
        let sem_c = Arc::clone(&sem);
        rt_handle.spawn(async move {
            let Ok(_permit) = sem_c.acquire_owned().await else {
                return;
            };
            let status = match tokio::task::spawn_blocking(move || {
                probe_tcp_latency(&host, port, Duration::from_millis(1400))
            })
            .await
            {
                Ok(Ok(rtt)) => OnlineStatus::Online((rtt.as_secs_f64() * 1000.0).round() as u32),
                _ => OnlineStatus::Offline,
            };
            let _ = tx_c.send(ProbeUpdate {
                profile_id: id,
                status,
            });
            rep();
        });
    }
}
