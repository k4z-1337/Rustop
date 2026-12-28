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

    fn wg_private_key_account(profile_id: Uuid) -> String {
        format!("wg_priv:{profile_id}")
    }

    fn wg_preshared_key_account(profile_id: Uuid) -> String {
        format!("wg_psk:{profile_id}")
    }

    fn wg_tunnel_private_key_account(tunnel_id: Uuid) -> String {
        format!("wgtun_priv:{tunnel_id}")
    }

    fn wg_tunnel_preshared_key_account(tunnel_id: Uuid) -> String {
        format!("wgtun_psk:{tunnel_id}")
    }

    fn ssh_password_account(profile_id: Uuid) -> String {
        format!("ssh_pass:{profile_id}")
    }

    fn ssh_key_passphrase_account(profile_id: Uuid) -> String {
        format!("ssh_keypass:{profile_id}")
    }

    fn legacy_proxy_account(profile_id: Uuid) -> String {
        format!("proxy:{profile_id}")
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

    pub fn set_wg_private_key(profile_id: Uuid, key: &str) -> Result<()> {
        Self::set_secret(&Self::wg_private_key_account(profile_id), key)
    }

    pub fn get_wg_private_key(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::wg_private_key_account(profile_id))
    }

    pub fn delete_wg_private_key(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::wg_private_key_account(profile_id))
    }

    pub fn set_wg_preshared_key(profile_id: Uuid, key: &str) -> Result<()> {
        Self::set_secret(&Self::wg_preshared_key_account(profile_id), key)
    }

    pub fn get_wg_preshared_key(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::wg_preshared_key_account(profile_id))
    }

    pub fn delete_wg_preshared_key(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::wg_preshared_key_account(profile_id))
    }

    pub fn set_wg_tunnel_private_key(tunnel_id: Uuid, key: &str) -> Result<()> {
        Self::set_secret(&Self::wg_tunnel_private_key_account(tunnel_id), key)
    }

    pub fn get_wg_tunnel_private_key(tunnel_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::wg_tunnel_private_key_account(tunnel_id))
    }

    pub fn delete_wg_tunnel_private_key(tunnel_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::wg_tunnel_private_key_account(tunnel_id))
    }

    pub fn set_wg_tunnel_preshared_key(tunnel_id: Uuid, key: &str) -> Result<()> {
        Self::set_secret(&Self::wg_tunnel_preshared_key_account(tunnel_id), key)
    }

    pub fn get_wg_tunnel_preshared_key(tunnel_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::wg_tunnel_preshared_key_account(tunnel_id))
    }

    pub fn delete_wg_tunnel_preshared_key(tunnel_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::wg_tunnel_preshared_key_account(tunnel_id))
    }

    pub fn delete_wg_tunnel_secrets(tunnel_id: Uuid) {
        let _ = Self::delete_wg_tunnel_private_key(tunnel_id);
        let _ = Self::delete_wg_tunnel_preshared_key(tunnel_id);
    }

    pub fn set_ssh_password(profile_id: Uuid, password: &str) -> Result<()> {
        Self::set_secret(&Self::ssh_password_account(profile_id), password)
    }

    pub fn get_ssh_password(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::ssh_password_account(profile_id))
    }

    pub fn delete_ssh_password(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::ssh_password_account(profile_id))
    }

    pub fn set_ssh_key_passphrase(profile_id: Uuid, passphrase: &str) -> Result<()> {
        Self::set_secret(&Self::ssh_key_passphrase_account(profile_id), passphrase)
    }

    pub fn get_ssh_key_passphrase(profile_id: Uuid) -> Option<String> {
        Self::get_secret(&Self::ssh_key_passphrase_account(profile_id))
    }

    pub fn delete_ssh_key_passphrase(profile_id: Uuid) -> Result<()> {
        Self::delete_secret(&Self::ssh_key_passphrase_account(profile_id))
    }

    pub fn delete_all_for_profile(profile_id: Uuid) {
        let _ = Self::delete_rdp_password(profile_id);
        let _ = Self::delete_gateway_password(profile_id);
        let _ = Self::delete_wg_private_key(profile_id);
        let _ = Self::delete_wg_preshared_key(profile_id);
        let _ = Self::delete_ssh_password(profile_id);
        let _ = Self::delete_ssh_key_passphrase(profile_id);
        let _ = Self::delete_secret(&Self::legacy_proxy_account(profile_id));
    }

    /// Deletes all saved RDP, Gateway, SSH, and WireGuard secrets for every known profile & tunnel ID, and on
    /// Windows also sweeps any orphaned `*.io.rustop.rdp` generic entries from Credential Manager.
    pub fn delete_all_rustop_credentials(known_profile_ids: &[Uuid]) -> usize {
        let mut removed = 0usize;
        for &id in known_profile_ids {
            if Self::get_rdp_password(id).is_some() {
                let _ = Self::delete_rdp_password(id);
                removed += 1;
            }
            if Self::get_gateway_password(id).is_some() {
                let _ = Self::delete_gateway_password(id);
                removed += 1;
            }
            if Self::get_wg_private_key(id).is_some() {
                let _ = Self::delete_wg_private_key(id);
                removed += 1;
            }
            if Self::get_wg_preshared_key(id).is_some() {
                let _ = Self::delete_wg_preshared_key(id);
                removed += 1;
            }
            if Self::get_wg_tunnel_private_key(id).is_some() {
                let _ = Self::delete_wg_tunnel_private_key(id);
                removed += 1;
            }
            if Self::get_wg_tunnel_preshared_key(id).is_some() {
                let _ = Self::delete_wg_tunnel_preshared_key(id);
                removed += 1;
            }
            if Self::get_ssh_password(id).is_some() {
                let _ = Self::delete_ssh_password(id);
                removed += 1;
            }
            if Self::get_ssh_key_passphrase(id).is_some() {
                let _ = Self::delete_ssh_key_passphrase(id);
                removed += 1;
            }
            if Self::get_secret(&Self::legacy_proxy_account(id)).is_some() {
                let _ = Self::delete_secret(&Self::legacy_proxy_account(id));
                removed += 1;
            }
        }
        #[cfg(windows)]
        {
            removed += Self::sweep_windows_credential_manager();
        }
        removed
    }

    #[cfg(windows)]
    fn sweep_windows_credential_manager() -> usize {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        use windows::Win32::Security::Credentials::{
            CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree,
        };
        use windows::core::PCWSTR;

        let filter_wide: Vec<u16> = OsStr::new(&format!("*.{SERVICE_NAME}"))
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut count = 0u32;
        let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();
        let enum_res = unsafe {
            CredEnumerateW(
                PCWSTR(filter_wide.as_ptr()),
                None,
                &mut count,
                &mut creds_ptr,
            )
        };
        if enum_res.is_err() || creds_ptr.is_null() {
            return 0;
        }

        let mut removed = 0usize;
        let slice = unsafe { std::slice::from_raw_parts(creds_ptr, count as usize) };
        for &cred in slice {
            if cred.is_null() {
                continue;
            }
            let target = unsafe { (*cred).TargetName };
            if !target.0.is_null()
                && unsafe { CredDeleteW(PCWSTR(target.0), CRED_TYPE_GENERIC, None) }.is_ok()
            {
                removed += 1;
            }
        }
        unsafe { CredFree(creds_ptr.cast()) };
        removed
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
