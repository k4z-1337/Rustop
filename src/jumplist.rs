//! Native Windows Taskbar Jump List integration (`ICustomDestinationList`).
//!
//! Matches classic `mstsc.exe` behavior: right-clicking the Rustop icon on the Windows
//! taskbar lists your most recently connected & saved profiles so clicking any entry
//! launches Rustop and connects automatically with saved credentials and proxy settings.

use crate::privacy::mask_host;
use crate::profile::{ConnectionProfile, ProfileStore};

/// Stable Windows AppUserModelID shared by `rustop.exe` and the Inno Setup shortcuts so
/// pinned taskbar icons and running instances share the exact same Jump List.
pub const RUSTOP_APP_USER_MODEL_ID: &str = "Rustop.RemoteDesktop";

/// A single entry displayed in the OS taskbar Jump List.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpListEntry {
    pub title: String,
    pub description: String,
    pub arguments: String,
}

/// Builds the ordered list of Jump List entries from `ProfileStore` (most recently connected
/// first, then favorites, then remaining saved profiles and unprofiled recent hosts).
pub fn build_jump_list_entries(store: &ProfileStore, max_items: usize) -> Vec<JumpListEntry> {
    if max_items == 0 {
        return Vec::new();
    }

    let mut entries = Vec::with_capacity(max_items);
    let mut covered_hosts: Vec<String> = Vec::new();

    // 1. Saved profiles with non-empty target hosts, sorted most-recently-connected first
    let mut profiles: Vec<&ConnectionProfile> = store
        .profiles
        .iter()
        .filter(|p| !p.general.computer.trim().is_empty())
        .collect();
    profiles.sort_by(|a, b| {
        b.last_connected
            .cmp(&a.last_connected)
            .then_with(|| b.favorite.cmp(&a.favorite))
            .then_with(|| {
                a.display_title()
                    .to_ascii_lowercase()
                    .cmp(&b.display_title().to_ascii_lowercase())
            })
    });

    for p in profiles {
        if entries.len() >= max_items {
            break;
        }
        let addr = p.general.display_address();
        let raw_computer = p.general.computer.trim().to_owned();
        let display_addr = if store.mask_addresses {
            mask_host(&addr)
        } else {
            addr.clone()
        };
        let title = if p.name.trim().is_empty()
            || p.name.trim().eq_ignore_ascii_case(&addr)
            || p.name.trim().eq_ignore_ascii_case(&raw_computer)
        {
            display_addr.clone()
        } else if store.mask_addresses {
            p.name.trim().to_owned()
        } else {
            format!("{} ({})", p.name.trim(), display_addr)
        };

        let description = format!("Connect to {title} in Rustop");
        let arguments = format!("--profile {}", p.id);
        entries.push(JumpListEntry {
            title,
            description,
            arguments,
        });
        covered_hosts.push(raw_computer);
        if !addr.is_empty() {
            covered_hosts.push(addr);
        }
    }

    // 2. Any extra recent hosts not already represented by a saved profile
    for host in &store.recent_computers {
        if entries.len() >= max_items {
            break;
        }
        let trimmed = host.trim();
        if trimmed.is_empty()
            || covered_hosts
                .iter()
                .any(|c| c.eq_ignore_ascii_case(trimmed))
        {
            continue;
        }
        let title = if store.mask_addresses {
            mask_host(trimmed)
        } else {
            trimmed.to_owned()
        };
        let description = format!("Connect to {title} in Rustop");
        let arguments = format!("/v:\"{}\"", trimmed.replace('"', ""));
        entries.push(JumpListEntry {
            title,
            description,
            arguments,
        });
        covered_hosts.push(trimmed.to_owned());
    }

    entries
}

/// Registers Rustop's explicit Windows AppUserModelID before creating the main window so
/// the Windows Taskbar attaches our Jump List consistently to pinned and active icons.
pub fn init_app_user_model_id() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        use windows::core::w;
        unsafe {
            let _ = SetCurrentProcessExplicitAppUserModelID(w!("Rustop.RemoteDesktop"));
        }
    }
}

/// Synchronizes the Windows Taskbar Jump List with the user's saved & recent connections.
/// Safe no-op on macOS and Linux.
pub fn sync_jump_list(store: &ProfileStore) {
    #[cfg(windows)]
    {
        if let Err(err) = win_impl::sync_jump_list_windows(store) {
            tracing::debug!(%err, "Could not update Windows Taskbar Jump List");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = store;
    }
}

/// Clears all entries from Rustop's Windows Taskbar Jump List (called by "Clear All Stored Data").
pub fn clear_jump_list() {
    #[cfg(windows)]
    {
        if let Err(err) = win_impl::clear_jump_list_windows() {
            tracing::debug!(%err, "Could not clear Windows Taskbar Jump List");
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use anyhow::{Context, Result};
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::UI::Shell::Common::{IObjectArray, IObjectCollection};
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{
        DestinationList, EnumerableObjectCollection, ICustomDestinationList, IShellLinkW, ShellLink,
    };
    use windows::core::{GUID, HSTRING, Interface, w};

    use super::{JumpListEntry, build_jump_list_entries};
    use crate::profile::ProfileStore;

    /// `PKEY_Title` (`{F29F85E0-4FF9-1068-AB91-08002B27B3D9}`, pid 2) sets the label of each
    /// Jump List shortcut item displayed when right-clicking the Windows taskbar icon.
    const PKEY_TITLE: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0xF29F85E0_4FF9_1068_AB91_08002B27B3D9),
        pid: 2,
    };

    struct ComInitGuard(bool);

    impl ComInitGuard {
        fn init() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            Self(hr.is_ok())
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn make_shell_link(
        exe_path: &HSTRING,
        title: &str,
        description: &str,
        arguments: &str,
    ) -> Result<IShellLinkW> {
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance(ShellLink)")?;
            link.SetPath(exe_path).context("IShellLinkW::SetPath")?;
            let args_h = HSTRING::from(arguments);
            link.SetArguments(&args_h)
                .context("IShellLinkW::SetArguments")?;
            link.SetIconLocation(exe_path, 0)
                .context("IShellLinkW::SetIconLocation")?;
            let desc_h = HSTRING::from(description);
            link.SetDescription(&desc_h)
                .context("IShellLinkW::SetDescription")?;

            let prop_store: IPropertyStore =
                link.cast().context("QueryInterface(IPropertyStore)")?;
            let pv = PROPVARIANT::from(title);
            prop_store
                .SetValue(&PKEY_TITLE, &pv)
                .context("IPropertyStore::SetValue(PKEY_TITLE)")?;
            prop_store.Commit().context("IPropertyStore::Commit")?;
            Ok(link)
        }
    }

    pub fn sync_jump_list_windows(store: &ProfileStore) -> Result<()> {
        let _com = ComInitGuard::init();
        let exe = std::env::current_exe().context("resolve current_exe")?;
        let exe_h = HSTRING::from(exe.as_os_str());

        unsafe {
            let dest_list: ICustomDestinationList =
                CoCreateInstance(&DestinationList, None, CLSCTX_INPROC_SERVER)
                    .context("CoCreateInstance(DestinationList)")?;
            dest_list
                .SetAppID(w!("Rustop.RemoteDesktop"))
                .context("SetAppID")?;

            let mut max_slots: u32 = 0;
            let _removed: IObjectArray =
                dest_list.BeginList(&mut max_slots).context("BeginList")?;

            let limit = (max_slots as usize).clamp(1, 10);
            let entries: Vec<JumpListEntry> = build_jump_list_entries(store, limit);

            if !entries.is_empty() {
                let recent_coll: IObjectCollection =
                    CoCreateInstance(&EnumerableObjectCollection, None, CLSCTX_INPROC_SERVER)
                        .context("CoCreateInstance(EnumerableObjectCollection)")?;
                for entry in &entries {
                    if let Ok(link) =
                        make_shell_link(&exe_h, &entry.title, &entry.description, &entry.arguments)
                    {
                        let _ = recent_coll.AddObject(&link);
                    }
                }
                let recent_arr: IObjectArray = recent_coll.cast()?;
                dest_list
                    .AppendCategory(w!("Recent Connections"), &recent_arr)
                    .context("AppendCategory")?;
            }

            // Always include a clean "New Connection" task (like classic mstsc.exe)
            let tasks_coll: IObjectCollection =
                CoCreateInstance(&EnumerableObjectCollection, None, CLSCTX_INPROC_SERVER)
                    .context("CoCreateInstance(EnumerableObjectCollection tasks)")?;
            if let Ok(new_conn) = make_shell_link(
                &exe_h,
                "New Connection",
                "Open Rustop launcher without auto-connecting",
                "/edit",
            ) {
                let _ = tasks_coll.AddObject(&new_conn);
            }
            let tasks_arr: IObjectArray = tasks_coll.cast()?;
            dest_list.AddUserTasks(&tasks_arr).context("AddUserTasks")?;

            dest_list.CommitList().context("CommitList")?;
        }

        Ok(())
    }

    pub fn clear_jump_list_windows() -> Result<()> {
        let _com = ComInitGuard::init();
        unsafe {
            let dest_list: ICustomDestinationList =
                CoCreateInstance(&DestinationList, None, CLSCTX_INPROC_SERVER)
                    .context("CoCreateInstance(DestinationList)")?;
            dest_list
                .DeleteList(w!("Rustop.RemoteDesktop"))
                .context("DeleteList")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};

    use super::*;

    #[test]
    fn orders_jump_list_most_recent_first_dedupes_and_masks_when_enabled() {
        let mut store = ProfileStore::default();
        let now = Utc::now();

        let mut old_prof = ConnectionProfile {
            name: "Workstation".into(),
            last_connected: Some(now - Duration::hours(5)),
            ..Default::default()
        };
        old_prof.general.computer = "10.0.0.10".into();

        let mut newest_prof = ConnectionProfile {
            last_connected: Some(now - Duration::minutes(2)),
            ..Default::default()
        };
        newest_prof.general.computer = "198.51.100.42:3390".into();

        let id_newest = newest_prof.id;
        let id_old = old_prof.id;
        store.profiles.push(old_prof);
        store.profiles.push(newest_prof);
        store.recent_computers = vec![
            "10.0.0.10".into(),        // already covered by profile -> deduped
            "legacy.box.local".into(), // extra unprofiled recent host
        ];

        let items = build_jump_list_entries(&store, 10);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].title, "198.51.100.42:3390");
        assert_eq!(items[0].arguments, format!("--profile {id_newest}"));
        assert_eq!(items[1].title, "Workstation (10.0.0.10)");
        assert_eq!(items[1].arguments, format!("--profile {id_old}"));
        assert_eq!(items[2].title, "legacy.box.local");
        assert_eq!(items[2].arguments, "/v:\"legacy.box.local\"");

        // Mask addresses mode hides raw IPs in taskbar Jump List labels
        store.mask_addresses = true;
        let masked = build_jump_list_entries(&store, 10);
        assert!(!masked[0].title.contains("198.51.100.42"));
        assert_eq!(masked[1].title, "Workstation");
        assert!(!masked[2].title.contains("legacy.box.local"));
    }
}
