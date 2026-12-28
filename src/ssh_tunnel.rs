//! Pure-Rust SSH Bastion / Jump Host Local Port Forwarding (`russh`).
//!
//! Lets Rustop connect to firewalled Windows RDP servers behind a Linux/BSD SSH jump host
//! natively in-process — no `ssh.exe`, PuTTY, or external terminal windows required.
//! Supports Ed25519 / RSA / ECDSA private keys (encrypted or unencrypted) and password auth.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, AuthResult, Config, Handler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::profile::SshJumpSettings;

/// Runtime SSH bastion secrets (never serialized to profile files — kept strictly in OS Keyring).
#[derive(Debug, Clone, Default)]
pub struct SshJumpSecrets {
    pub password: String,
    pub key_passphrase: String,
}

struct RustopSshHandler {
    host_label: String,
}

impl Handler for RustopSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        debug!(
            host = %self.host_label,
            host_key = ?server_public_key,
            "Accepted SSH bastion host key"
        );
        Ok(true)
    }
}

/// Connects and authenticates to the configured SSH jump host with keepalives enabled.
async fn connect_and_auth_ssh(
    ssh: &SshJumpSettings,
    secrets: &SshJumpSecrets,
    timeout: Duration,
) -> Result<(client::Handle<RustopSshHandler>, Duration)> {
    let host = ssh.host.trim();
    let user = ssh.username.trim();
    if host.is_empty() {
        bail!("SSH jump host address cannot be empty.");
    }
    if user.is_empty() {
        bail!("SSH jump host username cannot be empty.");
    }
    let port = if ssh.port == 0 { 22 } else { ssh.port };

    let start = Instant::now();
    let mut cfg = Config::default();
    cfg.inactivity_timeout = Some(Duration::from_secs(120));
    cfg.keepalive_interval = Some(Duration::from_secs(20));
    cfg.keepalive_max = 3;
    let config = Arc::new(cfg);
    let handler = RustopSshHandler {
        host_label: format!("{host}:{port}"),
    };

    let mut handle = tokio::time::timeout(timeout, client::connect(config, (host, port), handler))
        .await
        .map_err(|_| anyhow!("Timed out connecting to SSH bastion {host}:{port}"))?
        .with_context(|| format!("Could not connect to SSH bastion {host}:{port}"))?;

    let mut authenticated = false;

    // 1. Try private key authentication first if a key path is provided
    let key_path_str = ssh.key_path.trim();
    if !key_path_str.is_empty() {
        let key_path = Path::new(key_path_str);
        if !key_path.exists() {
            bail!("SSH private key file not found: {}", key_path.display());
        }
        let pass_opt = if secrets.key_passphrase.is_empty() {
            None
        } else {
            Some(secrets.key_passphrase.as_str())
        };
        let key_pair = load_secret_key(key_path, pass_opt).with_context(|| {
            format!(
                "Could not load SSH private key '{}' (check file format & passphrase)",
                key_path.display()
            )
        })?;
        let hash_alg = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg);
        let auth_res =
            tokio::time::timeout(timeout, handle.authenticate_publickey(user, key_with_alg))
                .await
                .map_err(|_| anyhow!("SSH public-key authentication timed out"))?
                .context("SSH public-key authentication failed")?;
        if matches!(auth_res, AuthResult::Success) {
            authenticated = true;
        }
    }

    // 2. Fallback to password authentication if supplied
    if !authenticated && !secrets.password.is_empty() {
        let auth_res = tokio::time::timeout(
            timeout,
            handle.authenticate_password(user, &secrets.password),
        )
        .await
        .map_err(|_| anyhow!("SSH password authentication timed out"))?
        .context("SSH password authentication failed")?;
        if matches!(auth_res, AuthResult::Success) {
            authenticated = true;
        }
    }

    if !authenticated {
        bail!(
            "SSH authentication rejected by {host}:{port} for user '{user}' (verify private key or password)."
        );
    }

    Ok((handle, start.elapsed()))
}

/// Probes SSH bastion login latency and, when `target_host` is non-empty, tests opening a real
/// `direct-tcpip` forwarding channel to `target_host:target_port`.
pub async fn probe_ssh_tunnel(
    ssh: &SshJumpSettings,
    secrets: &SshJumpSecrets,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(Duration, Option<Duration>)> {
    let (handle, ssh_rtt) = connect_and_auth_ssh(ssh, secrets, timeout).await?;
    let target = target_host.trim();
    if target.is_empty() {
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
            .await;
        return Ok((ssh_rtt, None));
    }

    let fwd_start = Instant::now();
    let ch = tokio::time::timeout(
        timeout,
        handle.channel_open_direct_tcpip(target, u32::from(target_port), "127.0.0.1", 0),
    )
    .await
    .map_err(|_| anyhow!("Timed out forwarding to {target}:{target_port} via SSH bastion"))?
    .with_context(|| {
        format!(
            "SSH bastion authenticated ({:.0} ms), but could not reach {target}:{target_port}",
            ssh_rtt.as_secs_f64() * 1000.0
        )
    })?;
    let fwd_rtt = fwd_start.elapsed();
    let _ = ch.eof().await;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
        .await;
    Ok((ssh_rtt, Some(fwd_rtt)))
}

async fn bridge_tcp_over_ssh(
    local_stream: &mut TcpStream,
    ssh: SshJumpSettings,
    secrets: SshJumpSecrets,
    target_host: String,
    target_port: u16,
    timeout: Duration,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let (handle, ssh_rtt) = connect_and_auth_ssh(&ssh, &secrets, timeout).await?;
    info!(
        bastion = %ssh.display_summary(),
        ssh_ms = format!("{:.1}", ssh_rtt.as_secs_f64() * 1000.0),
        target = %format!("{target_host}:{target_port}"),
        "SSH bastion connected — opening direct-tcpip tunnel"
    );

    let channel = tokio::time::timeout(
        timeout,
        handle.channel_open_direct_tcpip(
            target_host.as_str(),
            u32::from(target_port),
            "127.0.0.1",
            0,
        ),
    )
    .await
    .map_err(|_| anyhow!("Timed out opening SSH tunnel to {target_host}:{target_port}"))?
    .with_context(|| {
        format!("SSH bastion could not open TCP tunnel to {target_host}:{target_port}")
    })?;

    let mut ssh_stream = channel.into_stream();
    tokio::select! {
        _ = &mut shutdown_rx => {}
        res = tokio::io::copy_bidirectional(local_stream, &mut ssh_stream) => {
            if let Err(err) = res {
                debug!(%err, "SSH tunnel bidirectional copy ended");
            }
        }
    }

    let _ = ssh_stream.shutdown().await;
    let _ = local_stream.shutdown().await;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "session closed", "en")
        .await;
    Ok(())
}

/// Per-session local loopback TCP listener (`127.0.0.1:<ephemeral>`) transparently forwarding
/// IronRDP traffic through an in-process pure-Rust SSH Bastion / Jump Host.
pub struct LocalSshTunnel {
    local_addr: SocketAddr,
    last_error: Arc<Mutex<Option<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LocalSshTunnel {
    pub fn start(
        rt_handle: &tokio::runtime::Handle,
        ssh: SshJumpSettings,
        secrets: SshJumpSecrets,
        target_host: String,
        target_port: u16,
        timeout: Duration,
    ) -> Result<Self> {
        if !ssh.is_configured() {
            bail!("SSH jump host requires both Host and Username.");
        }
        if ssh.key_path.trim().is_empty() && secrets.password.is_empty() {
            bail!("Provide either an SSH private key file or an SSH password.");
        }

        let std_listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .context("failed to bind local loopback SSH tunnel")?;
        std_listener
            .set_nonblocking(true)
            .context("failed to set loopback SSH tunnel non-blocking")?;
        let local_addr = std_listener.local_addr()?;

        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let err_slot = Arc::clone(&last_error);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let _enter = rt_handle.enter();
        let listener = TcpListener::from_std(std_listener)
            .context("failed to register SSH loopback listener on Tokio runtime")?;

        info!(
            %local_addr,
            bastion = %ssh.display_summary(),
            target = %format!("{target_host}:{target_port}"),
            "Started pure-Rust SSH jump tunnel"
        );

        rt_handle.spawn(async move {
            let mut active_cancels: Vec<oneshot::Sender<()>> = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        for c in active_cancels.drain(..) {
                            let _ = c.send(());
                        }
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut local_stream, _)) = accepted else {
                            break;
                        };
                        let _ = local_stream.set_nodelay(true);
                        let ssh_clone = ssh.clone();
                        let sec_clone = secrets.clone();
                        let th = target_host.clone();
                        let err_out = Arc::clone(&err_slot);
                        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
                        active_cancels.push(cancel_tx);

                        tokio::spawn(async move {
                            if let Err(err) = bridge_tcp_over_ssh(
                                &mut local_stream,
                                ssh_clone,
                                sec_clone,
                                th,
                                target_port,
                                timeout,
                                cancel_rx,
                            )
                            .await
                            {
                                let msg = format!("{err:#}");
                                warn!(error = %msg, "SSH tunnel bridge error");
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

impl Drop for LocalSshTunnel {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_jump_settings_summary_and_validation() {
        let mut s = SshJumpSettings::default();
        assert!(!s.is_configured());
        assert!(!s.is_active());

        s.host = "bastion.example.com".to_owned();
        s.username = "ubuntu".to_owned();
        assert!(s.is_configured());
        assert!(!s.is_active());
        assert_eq!(s.display_summary(), "ubuntu@bastion.example.com");

        s.port = 2222;
        s.enabled = true;
        assert!(s.is_active());
        assert_eq!(s.display_summary(), "ubuntu@bastion.example.com:2222");
    }

    #[tokio::test]
    async fn ssh_tunnel_rejects_missing_auth_eagerly() {
        let ssh = SshJumpSettings {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            key_path: String::new(),
        };
        let res = LocalSshTunnel::start(
            &tokio::runtime::Handle::current(),
            ssh,
            SshJumpSecrets::default(),
            "10.0.0.5".to_owned(),
            3389,
            Duration::from_secs(2),
        );
        assert!(res.is_err());
    }
}
