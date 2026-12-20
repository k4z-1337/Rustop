<p align="center">
  <img src="assets/rustop_icon.png" alt="Rustop Icon" width="96" />
</p>

# Rustop

**Rustop** (*Rust + Desktop*) is a fast, modern, cross-platform Remote Desktop Protocol (RDP) client written in pure Rust with **1:1 classic Windows `mstsc.exe` feature parity**, saved connection profiles, OS-native credential security, and modern quality-of-life upgrades — while keeping the interface simple, uncluttered, and instant to use.

Runs natively on **Windows**, **Linux**, and **macOS**.

---

## Key Features

### 1:1 Classic `mstsc.exe` Parity
- **Simple Launch View + Expandable 5 Classic Tabs:** Opens directly to a clean `Computer / User name / Password / Connect` view with a **Show Options ▾** button revealing the classic **General**, **Display**, **Local Resources**, **Experience**, and **Advanced** tabs.
- **Full `.rdp` File Compatibility:** Open and Save standard `.rdp` files (including Windows `mstsc.exe` UTF-16LE BOM files) without ever exporting plaintext passwords.
- **Classic `mstsc.exe` CLI Support:**
  ```text
  rustop /v:192.168.1.50:3389 /f /admin /multimon /prompt
  rustop /edit server.rdp
  rustop /v:workstation.local /w:1920 /h:1080
  rustop --profile "Work Desktop"
  ```
- **Display:** Classic resolution slider (`640×480` → `4K` → `Full Screen`), custom `W×H`, HiDPI scale factor, 15/16/24/32-bit color depth, multi-monitor (`use multimon`), dynamic resize (`MS-RDPEDISP`), fit-to-window (`smart sizing`), 1:1 pixel mode, and pinnable auto-hide connection bar.
- **Local Resources:** Remote audio playback (local / remote / mute) & quality, microphone recording (`MS-RDPEAI`), keyboard hook modes, bidirectional native clipboard (Windows, macOS, Linux), printers & Windows Easy Print, smart cards, serial/parallel ports, PnP, and drive / custom folder redirection (`RDPDR`).
- **Experience:** Connection speed presets (Auto-detect, Modem, Broadband, Satellite, WAN, LAN), all 6 classic visual performance flags, persistent EGFX bitmap caching, automatic reconnection with cookie (`autoreconnection enabled`), EGFX / H.264 / RemoteFX graphics pipeline, and bulk compression.
- **Advanced & Enterprise Security:** NLA / CredSSP / Kerberos / TLS, Server Authentication modes (*Warn me* with interactive X.509 certificate inspector & TOFU SHA-256 pinning, *Do not connect* strict CA verification, *Connect without warning*), **RD Gateway** (`MS-TSGU` & `MS-RPCH`), `/admin` console session, Restricted Admin, Remote Credential Guard, Alternate Shell / Programs, RDS Load Balance Info, and Hyper-V VMConnect.

### Modern Rustop Upgrades (Without UI Bloat)
- **Saved Profiles Sidebar:** Collapsible profile manager with Favorites, Groups, search filter, one-click Connect, Duplicate, and OS Keyring password storage (Windows Credential Manager / macOS Keychain / Linux Secret Service).
- **Multi-Session Tabs:** Connect to multiple remote desktops simultaneously in one lightweight window.
- **Live Floating Connection Bar:** Security lock indicator, real-time RTT (ms) & FPS telemetry, one-click `Ctrl+Alt+Del` / `Win` / `Alt+Tab` / `Task Manager` / `PrintScreen`, lossless PNG screenshot capture, scaling mode toggle, and collapsible live diagnostics drawer.
- **Built-In Utilities:** Instant TCP port latency **Ping** tester and **Wake-on-LAN** magic packet sender on saved profiles.
- **Dark & Light Themes:** Crisp GPU-accelerated rendering via `wgpu` + `egui`.

---

## Building from Source

### Prerequisites
- Rust `1.95+` (edition 2024)
- **Windows:** Visual Studio Build Tools (MSVC + CMake for Opus audio)
- **Linux:** `cmake pkg-config libasound2-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libssl-dev`
- **macOS:** Xcode Command Line Tools + `cmake` (`brew install cmake`)

### Build & Run
```bash
# Run unit tests + real loopback IronRDP integration tests
cargo test

# Build optimized release binary
cargo build --release

# Launch Rustop
./target/release/rustop
```

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Enter` (in Launcher) | Connect immediately |
| `Ctrl+Alt+Enter` (in Session) | Toggle Full Screen |
| `Keys ▾` (Connection Bar) | Send `Ctrl+Alt+Del`, `Win`, `Alt+Tab`, `Ctrl+Shift+Esc`, `Alt+F4`, `PrintScreen` |

---

## Security & Credential Handling
- **Zero plaintext password files:** Saved passwords are stored exclusively in the native OS credential vault (`keyring`).
- **TOFU Certificate Pinning:** When Server Authentication is set to *Warn me*, Rustop inspects the leaf X.509 certificate, displays its SHA-256 fingerprint, Subject, Issuer, and validity window, and raises a prominent warning if a previously trusted server's certificate ever changes.
- **Safe `.rdp` Exports:** Secret keys (`cleartextpassword`, `gatewaypassword`, tokens) are stripped prior to writing `.rdp` files.

---

## License
Dual-licensed under MIT or Apache-2.0.
