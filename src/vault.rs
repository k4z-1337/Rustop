//! Encrypted Profile Vault Backup & Transfer (`.rustopvault`).
//!
//! Uses **Argon2id** (memory-hard KDF) + **AES-256-GCM** (authenticated encryption) so users
//! can back up or transfer all saved profiles, reusable WireGuard tunnels, command snippets,
//! and optional keyring credentials between Windows, Linux, and macOS with zero plaintext exposure.

use std::collections::HashMap;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::credentials::CredentialStore;
use crate::profile::{ConnectionProfile, ProfileStore, SavedWireGuardTunnel};
use crate::snippets::CommandSnippet;

const VAULT_MAGIC: &str = "RUSTOP_VAULT_V1";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultWireGuardSecrets {
    pub private_key: String,
    pub preshared_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultProfileSecrets {
    pub rdp_password: String,
    pub gateway_password: String,
    pub wg_private_key: String,
    pub wg_preshared_key: String,
    pub ssh_password: String,
    pub ssh_key_passphrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub exported_at_utc: String,
    pub profiles: Vec<ConnectionProfile>,
    #[serde(default)]
    pub wireguard_tunnels: Vec<SavedWireGuardTunnel>,
    #[serde(default)]
    pub snippets: Vec<CommandSnippet>,
    #[serde(default)]
    pub profile_secrets: HashMap<Uuid, VaultProfileSecrets>,
    #[serde(default)]
    pub tunnel_secrets: HashMap<Uuid, VaultWireGuardSecrets>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    magic: String,
    version: u32,
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Summary of an imported `.rustopvault` merge operation.
#[derive(Debug, Clone, Default)]
pub struct VaultImportSummary {
    pub profiles_merged: usize,
    pub tunnels_merged: usize,
    pub snippets_merged: usize,
    pub secrets_restored: usize,
}

/// Builds a `VaultPayload` from `ProfileStore`, optionally reading saved secrets from OS Keyring.
pub fn build_vault_payload(store: &ProfileStore, include_secrets: bool) -> VaultPayload {
    let mut profile_secrets = HashMap::new();
    let mut tunnel_secrets = HashMap::new();

    if include_secrets {
        for p in &store.profiles {
            let sec = VaultProfileSecrets {
                rdp_password: CredentialStore::get_rdp_password(p.id).unwrap_or_default(),
                gateway_password: CredentialStore::get_gateway_password(p.id).unwrap_or_default(),
                wg_private_key: CredentialStore::get_wg_private_key(p.id).unwrap_or_default(),
                wg_preshared_key: CredentialStore::get_wg_preshared_key(p.id).unwrap_or_default(),
                ssh_password: CredentialStore::get_ssh_password(p.id).unwrap_or_default(),
                ssh_key_passphrase: CredentialStore::get_ssh_key_passphrase(p.id)
                    .unwrap_or_default(),
            };
            if !sec.rdp_password.is_empty()
                || !sec.gateway_password.is_empty()
                || !sec.wg_private_key.is_empty()
                || !sec.wg_preshared_key.is_empty()
                || !sec.ssh_password.is_empty()
                || !sec.ssh_key_passphrase.is_empty()
            {
                profile_secrets.insert(p.id, sec);
            }
        }
        for tun in &store.wireguard_tunnels {
            let priv_k = CredentialStore::get_wg_tunnel_private_key(tun.id).unwrap_or_default();
            let psk = CredentialStore::get_wg_tunnel_preshared_key(tun.id).unwrap_or_default();
            if !priv_k.is_empty() || !psk.is_empty() {
                tunnel_secrets.insert(
                    tun.id,
                    VaultWireGuardSecrets {
                        private_key: priv_k,
                        preshared_key: psk,
                    },
                );
            }
        }
    }

    VaultPayload {
        exported_at_utc: Utc::now().to_rfc3339(),
        profiles: store.profiles.clone(),
        wireguard_tunnels: store.wireguard_tunnels.clone(),
        snippets: store.snippets.clone(),
        profile_secrets,
        tunnel_secrets,
    }
}

/// Encrypts a `VaultPayload` with Argon2id + AES-256-GCM into a portable JSON `.rustopvault` string.
pub fn encrypt_vault_payload(payload: &VaultPayload, passphrase: &str) -> Result<String> {
    if passphrase.chars().count() < 6 {
        bail!("Vault passphrase must be at least 6 characters.");
    }
    let plaintext = serde_json::to_vec(payload).context("failed to serialize vault payload")?;

    // Cryptographically random 16-byte salt & 12-byte GCM nonce sourced from OS CSPRNG
    let salt = *Uuid::new_v4().as_bytes();
    let nonce_seed = *Uuid::new_v4().as_bytes();
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_seed[..12]);

    let m_cost_kib = 32 * 1024; // 32 MiB memory-hard Argon2id
    let t_cost = 3;
    let p_cost = 1;
    let key = derive_key_argon2id(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;

    let cipher = Aes256Gcm::new_from_slice(&key).context("failed to initialize AES-256-GCM")?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))?;

    let envelope = VaultEnvelope {
        magic: VAULT_MAGIC.to_owned(),
        version: 1,
        kdf: "argon2id".to_owned(),
        m_cost_kib,
        t_cost,
        p_cost,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    };
    serde_json::to_string_pretty(&envelope).context("failed to format encrypted vault file")
}

/// Decrypts and authenticates a `.rustopvault` string using the user's passphrase.
pub fn decrypt_vault_payload(vault_text: &str, passphrase: &str) -> Result<VaultPayload> {
    let envelope: VaultEnvelope =
        serde_json::from_str(vault_text.trim_start_matches('\u{feff}'))
            .context("file is not a valid Rustop encrypted vault (.rustopvault)")?;
    if envelope.magic != VAULT_MAGIC || envelope.version != 1 {
        bail!("unsupported Rustop vault format or version");
    }
    if envelope.kdf != "argon2id" {
        bail!("unsupported vault KDF '{}'", envelope.kdf);
    }

    let salt = B64
        .decode(envelope.salt_b64.trim())
        .context("corrupt vault salt")?;
    let nonce_bytes = B64
        .decode(envelope.nonce_b64.trim())
        .context("corrupt vault nonce")?;
    let ciphertext = B64
        .decode(envelope.ciphertext_b64.trim())
        .context("corrupt vault ciphertext")?;

    if salt.len() != 16 || nonce_bytes.len() != 12 {
        bail!("corrupt vault cryptographic header");
    }

    let m_cost = envelope.m_cost_kib.clamp(1024, 256 * 1024);
    let t_cost = envelope.t_cost.clamp(1, 20);
    let p_cost = envelope.p_cost.clamp(1, 8);
    let key = derive_key_argon2id(passphrase, &salt, m_cost, t_cost, p_cost)?;

    let cipher = Aes256Gcm::new_from_slice(&key).context("failed to initialize AES-256-GCM")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| {
            anyhow::anyhow!("Wrong vault passphrase or corrupted/tampered .rustopvault file.")
        })?;

    serde_json::from_slice(&plaintext).context("failed to decode decrypted vault contents")
}

/// Exports the current `ProfileStore` (and optional OS Keyring secrets) to an encrypted `.rustopvault` file.
pub fn export_vault_file(
    store: &ProfileStore,
    path: &Path,
    passphrase: &str,
    include_secrets: bool,
) -> Result<VaultPayload> {
    let payload = build_vault_payload(store, include_secrets);
    let encrypted = encrypt_vault_payload(&payload, passphrase)?;
    std::fs::write(path, encrypted)
        .with_context(|| format!("failed to write encrypted vault to {}", path.display()))?;
    Ok(payload)
}

/// Decrypts a `.rustopvault` file and merges its profiles, tunnels, snippets, and secrets cleanly
/// into `store` (storing secrets strictly in OS Keyring when `restore_keyring` is true).
pub fn import_vault_file(
    store: &mut ProfileStore,
    path: &Path,
    passphrase: &str,
    restore_keyring: bool,
) -> Result<VaultImportSummary> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read vault file {}", path.display()))?;
    let payload = decrypt_vault_payload(&text, passphrase)?;
    Ok(merge_vault_payload(store, payload, restore_keyring))
}

pub fn merge_vault_payload(
    store: &mut ProfileStore,
    payload: VaultPayload,
    restore_keyring: bool,
) -> VaultImportSummary {
    let mut summary = VaultImportSummary::default();

    for tun in payload.wireguard_tunnels {
        if let Some(existing) = store.wireguard_tunnels.iter_mut().find(|t| t.id == tun.id) {
            *existing = tun;
        } else {
            store.wireguard_tunnels.push(tun);
        }
        summary.tunnels_merged += 1;
    }

    for prof in payload.profiles {
        store.upsert_profile(prof);
        summary.profiles_merged += 1;
    }

    for snip in payload.snippets {
        if let Some(existing) = store
            .snippets
            .iter_mut()
            .find(|s| s.id == snip.id || s.name.eq_ignore_ascii_case(&snip.name))
        {
            *existing = snip;
        } else {
            store.snippets.push(snip);
        }
        summary.snippets_merged += 1;
    }

    if restore_keyring {
        for (pid, sec) in payload.profile_secrets {
            if !sec.rdp_password.is_empty()
                && CredentialStore::set_rdp_password(pid, &sec.rdp_password).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.gateway_password.is_empty()
                && CredentialStore::set_gateway_password(pid, &sec.gateway_password).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.wg_private_key.is_empty()
                && CredentialStore::set_wg_private_key(pid, &sec.wg_private_key).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.wg_preshared_key.is_empty()
                && CredentialStore::set_wg_preshared_key(pid, &sec.wg_preshared_key).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.ssh_password.is_empty()
                && CredentialStore::set_ssh_password(pid, &sec.ssh_password).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.ssh_key_passphrase.is_empty()
                && CredentialStore::set_ssh_key_passphrase(pid, &sec.ssh_key_passphrase).is_ok()
            {
                summary.secrets_restored += 1;
            }
        }
        for (tid, sec) in payload.tunnel_secrets {
            if !sec.private_key.is_empty()
                && CredentialStore::set_wg_tunnel_private_key(tid, &sec.private_key).is_ok()
            {
                summary.secrets_restored += 1;
            }
            if !sec.preshared_key.is_empty()
                && CredentialStore::set_wg_tunnel_preshared_key(tid, &sec.preshared_key).is_ok()
            {
                summary.secrets_restored += 1;
            }
        }
    }

    summary
}

fn derive_key_argon2id(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let mut store = ProfileStore::default();
        let mut p = ConnectionProfile {
            name: "Prod DB".to_owned(),
            ..Default::default()
        };
        p.general.computer = "10.20.30.40".to_owned();
        let pid = p.id;
        store.upsert_profile(p);

        let mut payload = build_vault_payload(&store, false);
        payload.profile_secrets.insert(
            pid,
            VaultProfileSecrets {
                rdp_password: "SuperSecretPassword!99".to_owned(),
                ..Default::default()
            },
        );

        let enc = encrypt_vault_payload(&payload, "correct-horse-battery").expect("encrypt");
        // Verify no plaintext secrets leaked into the encrypted file
        assert!(!enc.contains("SuperSecretPassword!99"));
        assert!(!enc.contains("10.20.30.40"));

        // Correct passphrase decrypts cleanly
        let dec = decrypt_vault_payload(&enc, "correct-horse-battery").expect("decrypt");
        assert_eq!(dec.profiles.len(), 1);
        assert_eq!(dec.profiles[0].name, "Prod DB");
        assert_eq!(
            dec.profile_secrets.get(&pid).unwrap().rdp_password,
            "SuperSecretPassword!99"
        );

        // Wrong passphrase must fail
        assert!(decrypt_vault_payload(&enc, "wrong-passphrase").is_err());

        // Tampered ciphertext must fail AEAD verification
        let mut tampered = enc.clone();
        if let Some(pos) = tampered.find("\"ciphertext_b64\": \"") {
            let idx = pos + 20;
            let replacement = if tampered.as_bytes()[idx] == b'A' {
                "B"
            } else {
                "A"
            };
            tampered.replace_range(idx..idx + 1, replacement);
        }
        assert!(decrypt_vault_payload(&tampered, "correct-horse-battery").is_err());
    }
}
