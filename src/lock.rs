//! Application Lock (Windows Hello + salted Master PIN/Passphrase + Idle Auto-Lock).
//!
//! Never stores plaintext PINs or passphrases: uses a 16-byte random salt and 200,000-round
//! iterated SHA-256 key derivation with constant-time verification, plus optional native
//! Windows Hello (Face / Fingerprint / Windows PIN) via `UserConsentVerifier`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const KDF_ROUNDS: u32 = 200_000;

/// Persisted application-lock & idle-timeout settings stored inside `ProfileStore`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockSettings {
    /// Master switch: when true, Rustop starts locked and can be locked manually (`Ctrl+Alt+L`)
    /// or automatically after `idle_lock_minutes` of inactivity.
    pub enabled: bool,
    /// Allow unlocking via Windows Hello (Face, Fingerprint, or Windows PIN) on Windows 10/11.
    pub use_windows_hello: bool,
    /// Random 16-byte salt (hex) for Master PIN verification.
    pub pin_salt_hex: String,
    /// Salted 200,000-round SHA-256 hash (hex) of Master PIN / Passphrase.
    pub pin_hash_hex: String,
    /// Automatically lock Rustop after N minutes of no mouse/keyboard input (`0` = disabled).
    pub idle_lock_minutes: u32,
    /// When auto-locking due to idle timeout, also disconnect active RDP sessions.
    pub disconnect_on_idle_lock: bool,
}

impl LockSettings {
    pub fn has_master_pin(&self) -> bool {
        !self.pin_salt_hex.is_empty() && !self.pin_hash_hex.is_empty()
    }

    /// Returns `true` when App Lock is enabled AND has at least one working unlock factor
    /// (Master PIN or Windows Hello).
    pub fn is_actively_configured(&self) -> bool {
        self.enabled && (self.has_master_pin() || (cfg!(windows) && self.use_windows_hello))
    }

    /// Sets or updates the salted Master PIN/Passphrase hash.
    pub fn set_master_pin(&mut self, pin: &str) {
        let (salt_hex, hash_hex) = hash_master_pin(pin);
        self.pin_salt_hex = salt_hex;
        self.pin_hash_hex = hash_hex;
    }

    /// Clears the Master PIN hash.
    pub fn clear_master_pin(&mut self) {
        self.pin_salt_hex.clear();
        self.pin_hash_hex.clear();
    }

    /// Verifies a candidate PIN/Passphrase in constant time.
    pub fn verify_master_pin(&self, candidate: &str) -> bool {
        verify_master_pin(candidate, &self.pin_salt_hex, &self.pin_hash_hex)
    }
}

/// Derives a salted 200,000-round SHA-256 hash for a Master PIN/Passphrase.
pub fn hash_master_pin(pin: &str) -> (String, String) {
    let salt = *Uuid::new_v4().as_bytes();
    let salt_hex = encode_hex(&salt);
    let digest = derive_pin_digest(pin.as_bytes(), &salt);
    (salt_hex, encode_hex(&digest))
}

/// Constant-time verification of a Master PIN/Passphrase against its stored salt and hash.
pub fn verify_master_pin(candidate: &str, salt_hex: &str, expected_hash_hex: &str) -> bool {
    let Some(salt) = decode_hex(salt_hex) else {
        return false;
    };
    let Some(expected) = decode_hex(expected_hash_hex) else {
        return false;
    };
    if salt.len() != 16 || expected.len() != 32 {
        return false;
    }
    let actual = derive_pin_digest(candidate.as_bytes(), &salt);
    constant_time_eq(&actual, &expected)
}

fn derive_pin_digest(pin: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"rustop-lock-v1:");
    hasher.update(salt);
    hasher.update(b":");
    hasher.update(pin);
    let mut state: [u8; 32] = hasher.finalize().into();

    for round in 0..KDF_ROUNDS {
        let mut h = Sha256::new();
        h.update(state);
        h.update(salt);
        h.update(round.to_le_bytes());
        state = h.finalize().into();
    }
    state
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Checks whether native Windows Hello biometric/PIN verification is available on this device.
pub fn windows_hello_available() -> bool {
    #[cfg(windows)]
    {
        use windows::Security::Credentials::UI::{
            UserConsentVerifier, UserConsentVerifierAvailability,
        };
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Prompts the native OS Windows Hello dialog (Face / Fingerprint / Windows PIN).
/// Runs synchronously — invoke from a background worker thread so the UI never freezes.
pub fn prompt_windows_hello(message: &str) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use windows::Security::Credentials::UI::{
            UserConsentVerificationResult, UserConsentVerifier,
        };
        use windows::core::HSTRING;

        let msg = HSTRING::from(message);
        let result = UserConsentVerifier::RequestVerificationAsync(&msg)
            .and_then(|op| op.join())
            .map_err(|e| format!("Windows Hello error: {e}"))?;

        match result {
            UserConsentVerificationResult::Verified => Ok(true),
            UserConsentVerificationResult::Canceled => Ok(false),
            UserConsentVerificationResult::NotConfiguredForUser => {
                Err("Windows Hello is not configured for this Windows account.".to_owned())
            }
            UserConsentVerificationResult::DeviceNotPresent => {
                Err("No Windows Hello verification device is available.".to_owned())
            }
            UserConsentVerificationResult::DisabledByPolicy => {
                Err("Windows Hello is disabled by system policy.".to_owned())
            }
            UserConsentVerificationResult::RetriesExhausted => {
                Err("Too many failed Windows Hello attempts.".to_owned())
            }
            _ => Ok(false),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = message;
        Err("Windows Hello is only available on Windows 10/11.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_pin_salted_hash_verifies_and_rejects_wrong_pins() {
        let mut settings = LockSettings::default();
        assert!(!settings.has_master_pin());
        assert!(!settings.is_actively_configured());

        settings.set_master_pin("482910");
        settings.enabled = true;
        assert!(settings.has_master_pin());
        assert!(settings.is_actively_configured());
        assert_ne!(settings.pin_hash_hex, "482910");
        assert!(settings.verify_master_pin("482910"));
        assert!(!settings.verify_master_pin("482911"));
        assert!(!settings.verify_master_pin(""));

        // Two hashes of the same PIN must have distinct random salts & digests
        let (salt2, hash2) = hash_master_pin("482910");
        assert_ne!(salt2, settings.pin_salt_hex);
        assert_ne!(hash2, settings.pin_hash_hex);
        assert!(verify_master_pin("482910", &salt2, &hash2));
    }
}
