<p align="center">
  <img src="assets/rustop_icon.png" alt="Rustop Icon" width="112" />
</p>

<h1 align="center">Rustop</h1>

<p align="center">
  <strong>Modern, fast, cross-platform Remote Desktop (RDP) client written in pure Rust.</strong><br/>
  1:1 classic Windows <code>mstsc.exe</code> simplicity and feature parity — upgraded with saved profiles, OS keyring security, and GPU-accelerated rendering for <strong>Windows, Linux, and macOS</strong>.
</p>

<p align="center">
  <a href="https://github.com/k4z-1337/Rustop/releases/latest">
    <img src="https://img.shields.io/github/v/release/k4z-1337/Rustop?label=download&color=0078d7" alt="Latest Release" />
  </a>
  <a href="https://github.com/k4z-1337/Rustop/actions/workflows/ci.yml">
    <img src="https://github.com/k4z-1337/Rustop/actions/workflows/ci.yml/badge.svg" alt="CI Build" />
  </a>
  <img src="https://img.shields.io/badge/language-Rust%202024-orange?logo=rust" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Platforms" />
  <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-green" alt="License" />
</p>

---

## Download & Install

Grab the latest native installer or portable binary directly from [**GitHub Releases**](https://github.com/k4z-1337/Rustop/releases/latest):

| Platform | Native Installer (Recommended) | Portable |
|---|---|---|
| **Windows (x64)** | `rustop-windows-x86_64-setup.exe` *(Setup Wizard, Start Menu, optional `.rdp` association & PATH)* | `rustop-windows-x86_64.exe` / `.zip` |
| **macOS (Apple Silicon)** | `rustop-macos-arm64.dmg` *(Drag `Rustop.app` to Applications)* | `rustop-macos-arm64.tar.gz` |
| **Linux (x64)** | `rustop-linux-x86_64.deb` *(`sudo apt install ./rustop-linux-x86_64.deb`)* | `rustop-linux-x86_64.tar.gz` |

**Quick Windows PowerShell Install (no admin required):**
```powershell
irm https://raw.githubusercontent.com/k4z-1337/Rustop/main/installer/windows/install.ps1 | iex
```

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <strong>Compact View (Default)</strong><br/><br/>
      <img src="assets/screenshot_compact.png" alt="Rustop Compact View" width="420" />
    </td>
    <td align="center" width="50%">
      <strong>Expanded Options (Classic 5 Tabs)</strong><br/><br/>
      <img src="assets/screenshot_expanded.png" alt="Rustop Expanded View" width="420" />
    </td>
  </tr>
</table>

---

## Why Rustop?

Classic Windows Remote Desktop Connection (`mstsc.exe`) nailed simplicity — open it, type a computer name, click **Connect**. **Rustop** preserves that exact fast, zero-bloat experience across **Windows, Linux, and macOS**, while modernizing everything underneath in memory-safe Rust:

- **Instant & Simple UI:** Opens to a compact `mstsc.exe` dialog with saved profiles & recent hosts built right into the **Computer** dropdown. Click **Show Options** for the exact 5 classic tabs (**General**, **Display**, **Local Resources**, **Experience**, **Advanced**). Includes both **Dark** and **Light** themes.
- **100% Pure Rust RDP Engine:** Powered by [IronRDP](https://github.com/Devolutions/IronRDP) (`rustls` TLS, NLA / CredSSP / Kerberos, EGFX / H.264 / RemoteFX, persistent bitmap caching, bulk compression, and cookie-based auto-reconnect) with GPU-accelerated `wgpu` rendering.
- **Native OS Credential Security:** Saved passwords live exclusively in your OS vault (**Windows Credential Manager**, **macOS Keychain**, or **Linux Secret Service**) — never written to plaintext config files or `.rdp` exports.

---

## Feature Parity Matrix

| Area | Classic `mstsc.exe` Parity & Rustop Extras |
|---|---|
| **General & Profiles** | Saved named profiles with favorites & groups, recent computers dropdown, full `.rdp` import/export (including Windows UTF-16LE BOM `.rdp` files), OS Keyring credential storage |
| **Display** | Classic resolution slider (`640×480` → `4K` → `Full Screen`), custom `W×H`, HiDPI scale factor, 15/16/24/32-bit color depth, multi-monitor (`use multimon`), dynamic resize (`MS-RDPEDISP`), Fit Window (`smart sizing`), 1:1 pixel mode, pinnable auto-hide connection bar |
| **Local Resources** | Audio playback (local / remote / mute) & quality, **Microphone Passthrough (`MS-RDPEAI`)** with live local microphone/speaker device selector & **Windows 11 Multi-Device Audio Endpoints (`RDPAUDIO`)**, one-click `Mic` toggle on compact launcher & live sessions, keyboard hook modes, bidirectional native clipboard (Windows, macOS, Linux), printers & Windows Easy Print, smart cards, serial/parallel ports, PnP, drives & custom local folders (`RDPDR`) |
| **Experience** | Connection speed presets (Auto-detect, Modem, Broadband, Satellite, WAN, LAN), all 6 classic visual performance flags, persistent EGFX bitmap caching, automatic reconnection, EGFX / H.264 pipeline, bulk compression |
| **Advanced & Enterprise** | NLA / CredSSP / TLS, Server Authentication modes (*Warn me* with X.509 SHA-256 TOFU pinning & MITM change warning, *Do not connect* strict CA verification, *Connect without warning*), **RD Gateway** (`MS-TSGU` & `MS-RPCH`), `/admin`, Restricted Admin, Remote Credential Guard, Alternate Shell, Load Balance Info, Hyper-V VMConnect |
| **Active Session Extras** | Multi-session tabs, **Live Multi-Session Wall View (`Ctrl+Alt+G`)**, flat draggable/shrinkable fullscreen connection bar with live RTT & FPS telemetry, **Quick-Switch Command Palette (`Ctrl+Alt+K`)**, **Command Snippets & Keystroke Macros** (`{ENTER}`, `{TAB}`, `{WAIT:ms}`, `{WIN+R}`), **Paste as Keystrokes (`Ctrl+Alt+V`)**, **Instant Screenshot to Clipboard (`Ctrl+Alt+S`)** + **Pure-Rust Clip Recorder (`Ctrl+Alt+R` → GIF)**, **Drag-and-Drop File Transfer**, **Reusable Named WireGuard Tunnels** & **Built-in Pure-Rust SSH Bastion / Jump Host**, **“Wait for Reboot” Watchdog & Live Online Badges**, **Encrypted Vault Backup (`.rustopvault` — Argon2id + AES-256-GCM)**, **Screen Capture Shield (`Ctrl+Alt+P`)** + IP masking, **Windows Hello / Master PIN App Lock (`Ctrl+Alt+L`)**, **Native Windows System Tray Keep-Alive** & Taskbar Jump List, TCP **Ping**, and **Wake-on-LAN** |

---

## Classic `mstsc.exe` CLI Parity

Rustop understands both classic Windows `mstsc.exe` slash switches and modern cross-platform flags:

```bash
# Classic mstsc.exe syntax
rustop /v:192.168.1.50
rustop /v:workstation.local:3390 /f /admin /multimon
rustop /v:devbox.local /w:1920 /h:1080 /prompt
rustop /edit server.rdp

# Modern cross-platform CLI
rustop --profile "Work Desktop"
rustop --host 10.0.0.25 --user Administrator --fullscreen
rustop --list-profiles
```

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Enter` (Launcher) | Connect immediately |
| `Ctrl+Alt+K` | Quick-Switch Command Palette (jump tabs, saved profiles, snippets, or actions) |
| `Ctrl+Alt+G` | Live Multi-Session Wall View (all open desktops side-by-side) |
| `Ctrl+Alt+V` (Session) | Paste clipboard text as hardware keystrokes (works on lock screens & UAC; `Esc` cancels) |
| `Ctrl+Alt+S` (Session) | Instant Screenshot straight to OS clipboard |
| `Ctrl+Alt+R` (Session) | Start / Stop Pure-Rust Session Clip Recording (`.gif`) |
| `Ctrl+Alt+Enter` (Session) | Toggle Full Screen |
| `Ctrl+Alt+P` | Toggle Screen Capture Shield (black out window from OBS/Discord/screenshots) |
| `Ctrl+Alt+L` | Lock Rustop immediately (Windows Hello / Master PIN) |
| `Keys ▾` (Toolbar / Bar) | Send `Ctrl+Alt+Del`, `Win`, `Alt+Tab`, `Ctrl+Shift+Esc`, `Alt+F4`, `PrintScreen` |

---

## Building from Source

### Prerequisites
- **Rust `1.95+`** (Edition 2024)
- **Windows:** Visual Studio Build Tools (MSVC + CMake)
- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get install -y cmake pkg-config libasound2-dev \
    libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libgtk-3-dev \
    libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libssl-dev
  ```
- **macOS:** Xcode Command Line Tools & CMake (`brew install cmake`)

### Build & Test
```bash
git clone https://github.com/k4z-1337/Rustop.git
cd Rustop

# Run all unit tests + live loopback TLS/RDP integration tests
cargo test

# Build optimized release binary
cargo build --release

# Launch Rustop
./target/release/rustop
```

---

## Security
- **Zero plaintext passwords:** Credentials are stored strictly in the native OS keyring via `keyring` and stripped from every `.rdp` export.
- **TOFU X.509 Certificate Pinning:** When Server Authentication is set to **Warn me**, Rustop parses the leaf X.509 certificate, displays its SHA-256 fingerprint, Subject, and Issuer, and raises a clear warning if a previously trusted host's fingerprint ever changes.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or Apache-2.0.
