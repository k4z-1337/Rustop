use anyhow::{Context, Result};
use uuid::Uuid;

const SERVICE_NAME: &str = "io.rustop.rdp";

/// Secure credential vault backed by the native OS Keyring:
/// - Windows: Windows Credential Manager
/// - macOS: Keychain Services
/// - Linux: Secret Service (via zbus)
///
/// Passwords are NEVER serialized to profile files or `.rdp` exports.
pub struct CredentialStore;

impl CredentialStore {
    fn rdp_account(profile_id: Uuid) -> String {
        format!("rdp:{profile_id}")
    }

    fn gateway_account(profile_id: Uuid) -> String {
        format!("gw:{profile_id}")
    }

    pub fn set_rdp_password(profile_id: Uuid, password: &str) -> Result<()> {
        Self::set_secret(&Self::rdp_account(profile_id), password)
    }

    pub fn get_rdp_password(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::rdp_account(profile_id))
    }

    pub fn delete_rdp_password(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::rdp_account(profile_id))
    }

    pub fn set_gateway_password(profile_id: Uuid, password: &str) -> Result<()> {
        Self::set_secret(&Self::gateway_account(profile_id), password)
    }

    pub fn get_gateway_password(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::gateway_account(profile_id))
    }

    pub fn delete_gateway_password(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::gateway_account(profile_id))
    }

    pub fn delete_all_for_profile(profile_id: Uuid) {
        let _ = Self::delete_rdp_password(profile_id);
        let _ = Self::delete_gateway_password(profile_id);
    }

    fn set_secret(account: &str, secret: &str) -> Result<()> {
        if secret.is_empty() {
            let _ = Self::delete_secret(account);
            return Ok(());
        }
        let entry = keyring::Entry::new(SERVICE_NAME, account)
            .with_context(|| format!("failed to open OS keyring entry for {account}"))?;
        entry
            .set_password(secret)
            .with_context(|| format!("failed to store credential in OS keyring for {account}"))?;
        Ok(())
    }

    fn get_secret(account: &str) -> Option<String> {
        let entry = keyring::Entry::new(SERVICE_NAME, account).ok()?;
        entry.get_password().ok()
    }

    fn delete_secret(account: &str) -> Result<()> {
        let entry = keyring::Entry::new(SERVICE_NAME, account)
            .with_context(|| format!("failed to open OS keyring entry for {account}"))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(err).context("failed to delete credential from OS keyring"),
        }
    }
}
