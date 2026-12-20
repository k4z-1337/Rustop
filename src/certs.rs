use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::Decode;

use crate::profile::ProfileStore;

/// Parsed human-readable metadata from a server's leaf X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub endpoint: String,
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub validation_error: String,
}

impl CertificateInfo {
    /// Parses a DER-encoded X.509 certificate and formats its SHA-256 fingerprint & fields.
    pub fn from_der(der: &[u8], endpoint: &str, validation_error: &str) -> Self {
        let fingerprint_sha256 = sha256_fingerprint(der);
        match Certificate::from_der(der) {
            Ok(cert) => {
                let tbs = cert.tbs_certificate();
                Self {
                    endpoint: endpoint.to_owned(),
                    fingerprint_sha256,
                    subject: tbs.subject().to_string(),
                    issuer: tbs.issuer().to_string(),
                    not_before: tbs.validity().not_before.to_string(),
                    not_after: tbs.validity().not_after.to_string(),
                    validation_error: validation_error.to_owned(),
                }
            }
            Err(_) => Self {
                endpoint: endpoint.to_owned(),
                fingerprint_sha256,
                subject: "(unparseable X.509 subject)".to_owned(),
                issuer: "(unknown)".to_owned(),
                not_before: "-".to_owned(),
                not_after: "-".to_owned(),
                validation_error: validation_error.to_owned(),
            },
        }
    }
}

/// Computes colon-separated uppercase SHA-256 fingerprint (e.g. `4A:9C:...`).
pub fn sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedCertificateEntry {
    pub endpoint: String,
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub trusted_at: DateTime<Utc>,
}

/// Trust-On-First-Use (TOFU) certificate store persisted in `trusted_certs.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedCertStore {
    pub entries: BTreeMap<String, TrustedCertificateEntry>,
}

impl TrustedCertStore {
    pub fn default_file_path() -> PathBuf {
        ProfileStore::config_dir().join("trusted_certs.json")
    }

    pub fn load_default() -> Self {
        Self::load_from(&Self::default_file_path()).unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read trusted certs {}", path.display()))?;
        let store: Self = serde_json::from_str(&text)
            .with_context(|| format!("failed to parse trusted certs {}", path.display()))?;
        Ok(store)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save_to(&Self::default_file_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn key(endpoint: &str) -> String {
        endpoint.trim().to_ascii_lowercase()
    }

    pub fn is_trusted(&self, endpoint: &str, fingerprint_sha256: &str) -> bool {
        self.entries.get(&Self::key(endpoint)).is_some_and(|e| {
            e.fingerprint_sha256
                .eq_ignore_ascii_case(fingerprint_sha256)
        })
    }

    pub fn previous_fingerprint(&self, endpoint: &str) -> Option<&str> {
        self.entries
            .get(&Self::key(endpoint))
            .map(|e| e.fingerprint_sha256.as_str())
    }

    pub fn trust(&mut self, info: &CertificateInfo) {
        let key = Self::key(&info.endpoint);
        self.entries.insert(
            key,
            TrustedCertificateEntry {
                endpoint: info.endpoint.clone(),
                fingerprint_sha256: info.fingerprint_sha256.clone(),
                subject: info.subject.clone(),
                issuer: info.issuer.clone(),
                trusted_at: Utc::now(),
            },
        );
    }

    pub fn revoke(&mut self, endpoint: &str) -> bool {
        self.entries.remove(&Self::key(endpoint)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fingerprint_and_tofu_store_roundtrip() {
        let fp = sha256_fingerprint(b"test-cert-der");
        assert_eq!(fp.split(':').count(), 32);

        let dir = tempdir().unwrap();
        let path = dir.path().join("trusted_certs.json");
        let mut store = TrustedCertStore::default();
        let info = CertificateInfo {
            endpoint: "rdp.lab.local:3389".into(),
            fingerprint_sha256: fp.clone(),
            subject: "CN=rdp.lab.local".into(),
            issuer: "CN=rdp.lab.local".into(),
            not_before: "2026-01-01".into(),
            not_after: "2027-01-01".into(),
            validation_error: "self-signed".into(),
        };
        assert!(!store.is_trusted("rdp.lab.local:3389", &fp));
        store.trust(&info);
        assert!(store.is_trusted("RDP.LAB.LOCAL:3389", &fp));
        assert!(!store.is_trusted("rdp.lab.local:3389", "00:11"));

        store.save_to(&path).unwrap();
        let loaded = TrustedCertStore::load_from(&path).unwrap();
        assert!(loaded.is_trusted("rdp.lab.local:3389", &fp));
    }
}
