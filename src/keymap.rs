use egui::Key;
use ironrdp::input::{Operation, Scancode};

/// Standard PC/AT Set-1 modifier scancodes.
pub const SCANCODE_LCTRL: Scancode = Scancode::from_u8(false, 0x1D);
pub const SCANCODE_LSHIFT: Scancode = Scancode::from_u8(false, 0x2A);
pub const SCANCODE_LALT: Scancode = Scancode::from_u8(false, 0x38);
pub const SCANCODE_LWIN: Scancode = Scancode::from_u8(true, 0x5B);
pub const SCANCODE_DELETE: Scancode = Scancode::from_u8(true, 0x53);
pub const SCANCODE_TAB: Scancode = Scancode::from_u8(false, 0x0F);
pub const SCANCODE_ENTER: Scancode = Scancode::from_u8(false, 0x1C);
pub const SCANCODE_ESC: Scancode = Scancode::from_u8(false, 0x01);
pub const SCANCODE_F4: Scancode = Scancode::from_u8(false, 0x3E);
pub const SCANCODE_PRINTSCREEN: Scancode = Scancode::from_u8(true, 0x37);
pub const SCANCODE_X: Scancode = Scancode::from_u8(false, 0x2D);
pub const SCANCODE_C: Scancode = Scancode::from_u8(false, 0x2E);
pub const SCANCODE_V: Scancode = Scancode::from_u8(false, 0x2F);

/// Tracks local modifier keys currently pressed in the remote session so we never leak stuck keys.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeldModifiers {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub win: bool,
}

impl HeldModifiers {
    /// Emits press/release scancode operations to synchronize remote modifier state with `egui::Modifiers`.
    pub fn sync_from_egui(&mut self, mods: egui::Modifiers, forward_win: bool) -> Vec<Operation> {
        let mut ops = Vec::new();
        let desired_ctrl = mods.ctrl;
        let desired_shift = mods.shift;
        let desired_alt = mods.alt;
        let desired_win = forward_win && mods.mac_cmd;

        Self::diff_mod(&mut self.ctrl, desired_ctrl, SCANCODE_LCTRL, &mut ops);
        Self::diff_mod(&mut self.shift, desired_shift, SCANCODE_LSHIFT, &mut ops);
        Self::diff_mod(&mut self.alt, desired_alt, SCANCODE_LALT, &mut ops);
        Self::diff_mod(&mut self.win, desired_win, SCANCODE_LWIN, &mut ops);
        ops
    }

    fn diff_mod(current: &mut bool, desired: bool, scancode: Scancode, ops: &mut Vec<Operation>) {
        if *current != desired {
            *current = desired;
            if desired {
                ops.push(Operation::KeyPressed(scancode));
            } else {
                ops.push(Operation::KeyReleased(scancode));
            }
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Maps a cross-platform `egui::Key` to a PC/AT Set-1 RDP `Scancode`.
pub fn egui_key_to_scancode(key: Key) -> Option<Scancode> {
    let (ext, code) = match key {
        Key::Escape => (false, 0x01),
        Key::Num1 => (false, 0x02),
        Key::Num2 => (false, 0x03),
        Key::Num3 => (false, 0x04),
        Key::Num4 => (false, 0x05),
        Key::Num5 => (false, 0x06),
        Key::Num6 => (false, 0x07),
        Key::Num7 => (false, 0x08),
        Key::Num8 => (false, 0x09),
        Key::Num9 => (false, 0x0A),
        Key::Num0 => (false, 0x0B),
        Key::Minus => (false, 0x0C),
        Key::Equals | Key::Plus => (false, 0x0D),
        Key::Backspace => (false, 0x0E),
        Key::Tab => (false, 0x0F),
        Key::Q => (false, 0x10),
        Key::W => (false, 0x11),
        Key::E => (false, 0x12),
        Key::R => (false, 0x13),
        Key::T => (false, 0x14),
        Key::Y => (false, 0x15),
        Key::U => (false, 0x16),
        Key::I => (false, 0x17),
        Key::O => (false, 0x18),
        Key::P => (false, 0x19),
        Key::OpenBracket | Key::OpenCurlyBracket => (false, 0x1A),
        Key::CloseBracket | Key::CloseCurlyBracket => (false, 0x1B),
        Key::Enter => (false, 0x1C),
        Key::A => (false, 0x1E),
        Key::S => (false, 0x1F),
        Key::D => (false, 0x20),
        Key::F => (false, 0x21),
        Key::G => (false, 0x22),
        Key::H => (false, 0x23),
        Key::J => (false, 0x24),
        Key::K => (false, 0x25),
        Key::L => (false, 0x26),
        Key::Semicolon | Key::Colon => (false, 0x27),
        Key::Quote => (false, 0x28),
        Key::Backtick => (false, 0x29),
        Key::Backslash | Key::Pipe => (false, 0x2B),
        Key::Z => (false, 0x2C),
        Key::X => (false, 0x2D),
        Key::C => (false, 0x2E),
        Key::V => (false, 0x2F),
        Key::B => (false, 0x30),
        Key::N => (false, 0x31),
        Key::M => (false, 0x32),
        Key::Comma => (false, 0x33),
        Key::Period => (false, 0x34),
        Key::Slash | Key::Questionmark => (false, 0x35),
        Key::Space => (false, 0x39),
        Key::F1 => (false, 0x3B),
        Key::F2 => (false, 0x3C),
        Key::F3 => (false, 0x3D),
        Key::F4 => (false, 0x3E),
        Key::F5 => (false, 0x3F),
        Key::F6 => (false, 0x40),
        Key::F7 => (false, 0x41),
        Key::F8 => (false, 0x42),
        Key::F9 => (false, 0x43),
        Key::F10 => (false, 0x44),
        Key::F11 => (false, 0x57),
        Key::F12 => (false, 0x58),
        Key::F13 => (false, 0x64),
        Key::F14 => (false, 0x65),
        Key::F15 => (false, 0x66),
        Key::F16 => (false, 0x67),
        Key::F17 => (false, 0x68),
        Key::F18 => (false, 0x69),
        Key::F19 => (false, 0x6A),
        Key::F20 => (false, 0x6B),
        Key::F21 => (false, 0x6C),
        Key::F22 => (false, 0x6D),
        Key::F23 => (false, 0x6E),
        Key::F24 => (false, 0x76),
        Key::Home => (true, 0x47),
        Key::ArrowUp => (true, 0x48),
        Key::PageUp => (true, 0x49),
        Key::ArrowLeft => (true, 0x4B),
        Key::ArrowRight => (true, 0x4D),
        Key::End => (true, 0x4F),
        Key::ArrowDown => (true, 0x50),
        Key::PageDown => (true, 0x51),
        Key::Insert => (true, 0x52),
        Key::Delete => (true, 0x53),
        _ => return None,
    };
    Some(Scancode::from_u8(ext, code))
}

/// Builds the RDP operation sequence for sending `Ctrl+Alt+Del` to the remote Windows session.
pub fn combo_ctrl_alt_del() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_LCTRL),
        Operation::KeyPressed(SCANCODE_LALT),
        Operation::KeyPressed(SCANCODE_DELETE),
        Operation::KeyReleased(SCANCODE_DELETE),
        Operation::KeyReleased(SCANCODE_LALT),
        Operation::KeyReleased(SCANCODE_LCTRL),
    ]
}

/// Sends a tap of the Windows Start key.
pub fn combo_win_key() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_LWIN),
        Operation::KeyReleased(SCANCODE_LWIN),
    ]
}

/// Sends `Alt+Tab` to switch windows inside the remote session.
pub fn combo_alt_tab() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_LALT),
        Operation::KeyPressed(SCANCODE_TAB),
        Operation::KeyReleased(SCANCODE_TAB),
        Operation::KeyReleased(SCANCODE_LALT),
    ]
}

/// Sends `Ctrl+Shift+Esc` to open Task Manager on the remote Windows host.
pub fn combo_task_manager() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_LCTRL),
        Operation::KeyPressed(SCANCODE_LSHIFT),
        Operation::KeyPressed(SCANCODE_ESC),
        Operation::KeyReleased(SCANCODE_ESC),
        Operation::KeyReleased(SCANCODE_LSHIFT),
        Operation::KeyReleased(SCANCODE_LCTRL),
    ]
}

/// Sends `Alt+F4` to close the active window on the remote host.
pub fn combo_alt_f4() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_LALT),
        Operation::KeyPressed(SCANCODE_F4),
        Operation::KeyReleased(SCANCODE_F4),
        Operation::KeyReleased(SCANCODE_LALT),
    ]
}

/// Sends `PrintScreen` to the remote host.
pub fn combo_print_screen() -> Vec<Operation> {
    vec![
        Operation::KeyPressed(SCANCODE_PRINTSCREEN),
        Operation::KeyReleased(SCANCODE_PRINTSCREEN),
    ]
}

/// Converts arbitrary clipboard text into per-character RDP keyboard `Operation` sequences
/// ("Paste as Keystrokes") so passwords & commands work even on Windows lock screens,
/// UAC prompts, BIOS/VM consoles, and servers where clipboard `Ctrl+V` is disabled.
///
/// Uses genuine PC/AT US-QWERTY hardware scancodes for printable ASCII, Enter, and Tab
/// (which `winlogon.exe` and UAC always accept!) and RDP Unicode events for non-ASCII chars.
pub fn text_to_rdp_keystrokes(text: &str, max_chars: usize) -> Vec<Vec<Operation>> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if out.len() >= max_chars {
            break;
        }
        // Collapse CRLF into a single Enter keystroke
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push(vec![
                Operation::KeyPressed(SCANCODE_ENTER),
                Operation::KeyReleased(SCANCODE_ENTER),
            ]);
            continue;
        }
        if ch == '\n' {
            out.push(vec![
                Operation::KeyPressed(SCANCODE_ENTER),
                Operation::KeyReleased(SCANCODE_ENTER),
            ]);
            continue;
        }
        if ch == '\t' {
            out.push(vec![
                Operation::KeyPressed(SCANCODE_TAB),
                Operation::KeyReleased(SCANCODE_TAB),
            ]);
            continue;
        }
        if let Some((sc, shifted)) = ascii_char_to_scancode(ch) {
            if shifted {
                out.push(vec![
                    Operation::KeyPressed(SCANCODE_LSHIFT),
                    Operation::KeyPressed(sc),
                    Operation::KeyReleased(sc),
                    Operation::KeyReleased(SCANCODE_LSHIFT),
                ]);
            } else {
                out.push(vec![Operation::KeyPressed(sc), Operation::KeyReleased(sc)]);
            }
        } else if !ch.is_control() {
            out.push(vec![
                Operation::UnicodeKeyPressed(ch),
                Operation::UnicodeKeyReleased(ch),
            ]);
        }
    }
    out
}

/// Maps printable US-QWERTY ASCII characters to `(Scancode, needs_shift)`.
fn ascii_char_to_scancode(ch: char) -> Option<(Scancode, bool)> {
    let (code, shift) = match ch {
        ' ' => (0x39, false),
        '1' => (0x02, false),
        '!' => (0x02, true),
        '2' => (0x03, false),
        '@' => (0x03, true),
        '3' => (0x04, false),
        '#' => (0x04, true),
        '4' => (0x05, false),
        '$' => (0x05, true),
        '5' => (0x06, false),
        '%' => (0x06, true),
        '6' => (0x07, false),
        '^' => (0x07, true),
        '7' => (0x08, false),
        '&' => (0x08, true),
        '8' => (0x09, false),
        '*' => (0x09, true),
        '9' => (0x0A, false),
        '(' => (0x0A, true),
        '0' => (0x0B, false),
        ')' => (0x0B, true),
        '-' => (0x0C, false),
        '_' => (0x0C, true),
        '=' => (0x0D, false),
        '+' => (0x0D, true),
        'q' => (0x10, false),
        'Q' => (0x10, true),
        'w' => (0x11, false),
        'W' => (0x11, true),
        'e' => (0x12, false),
        'E' => (0x12, true),
        'r' => (0x13, false),
        'R' => (0x13, true),
        't' => (0x14, false),
        'T' => (0x14, true),
        'y' => (0x15, false),
        'Y' => (0x15, true),
        'u' => (0x16, false),
        'U' => (0x16, true),
        'i' => (0x17, false),
        'I' => (0x17, true),
        'o' => (0x18, false),
        'O' => (0x18, true),
        'p' => (0x19, false),
        'P' => (0x19, true),
        '[' => (0x1A, false),
        '{' => (0x1A, true),
        ']' => (0x1B, false),
        '}' => (0x1B, true),
        'a' => (0x1E, false),
        'A' => (0x1E, true),
        's' => (0x1F, false),
        'S' => (0x1F, true),
        'd' => (0x20, false),
        'D' => (0x20, true),
        'f' => (0x21, false),
        'F' => (0x21, true),
        'g' => (0x22, false),
        'G' => (0x22, true),
        'h' => (0x23, false),
        'H' => (0x23, true),
        'j' => (0x24, false),
        'J' => (0x24, true),
        'k' => (0x25, false),
        'K' => (0x25, true),
        'l' => (0x26, false),
        'L' => (0x26, true),
        ';' => (0x27, false),
        ':' => (0x27, true),
        '\'' => (0x28, false),
        '"' => (0x28, true),
        '`' => (0x29, false),
        '~' => (0x29, true),
        '\\' => (0x2B, false),
        '|' => (0x2B, true),
        'z' => (0x2C, false),
        'Z' => (0x2C, true),
        'x' => (0x2D, false),
        'X' => (0x2D, true),
        'c' => (0x2E, false),
        'C' => (0x2E, true),
        'v' => (0x2F, false),
        'V' => (0x2F, true),
        'b' => (0x30, false),
        'B' => (0x30, true),
        'n' => (0x31, false),
        'N' => (0x31, true),
        'm' => (0x32, false),
        'M' => (0x32, true),
        ',' => (0x33, false),
        '<' => (0x33, true),
        '.' => (0x34, false),
        '>' => (0x34, true),
        '/' => (0x35, false),
        '?' => (0x35, true),
        _ => return None,
    };
    Some((Scancode::from_u8(false, code), shift))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_core_keys_to_expected_pc_at_scancodes() {
        assert_eq!(
            egui_key_to_scancode(Key::Escape),
            Some(Scancode::from_u8(false, 0x01))
        );
        assert_eq!(
            egui_key_to_scancode(Key::Enter),
            Some(Scancode::from_u8(false, 0x1C))
        );
        assert_eq!(
            egui_key_to_scancode(Key::A),
            Some(Scancode::from_u8(false, 0x1E))
        );
        assert_eq!(
            egui_key_to_scancode(Key::Delete),
            Some(Scancode::from_u8(true, 0x53))
        );
        assert_eq!(
            egui_key_to_scancode(Key::ArrowUp),
            Some(Scancode::from_u8(true, 0x48))
        );
        assert_eq!(
            egui_key_to_scancode(Key::F12),
            Some(Scancode::from_u8(false, 0x58))
        );
    }

    #[test]
    fn modifier_sync_emits_only_transitions() {
        let mut held = HeldModifiers::default();
        let mods = egui::Modifiers {
            ctrl: true,
            shift: true,
            ..Default::default()
        };
        let ops = held.sync_from_egui(mods, false);
        assert_eq!(ops.len(), 2);
        // Same state emits nothing
        assert!(held.sync_from_egui(mods, false).is_empty());
        // Releasing all emits 2 releases
        let release_ops = held.sync_from_egui(egui::Modifiers::NONE, false);
        assert_eq!(release_ops.len(), 2);
    }

    #[test]
    fn text_to_rdp_keystrokes_handles_ascii_shift_crlf_tab_and_unicode() {
        let seqs = text_to_rdp_keystrokes("Ab!\r\n\té", 64);
        assert_eq!(seqs.len(), 6);
        // 'A' uses LShift + 0x1E
        assert_eq!(seqs[0].len(), 4);
        // 'b' is unshifted 0x30
        assert_eq!(seqs[1].len(), 2);
        // '!' uses LShift + 0x02
        assert_eq!(seqs[2].len(), 4);
        // '\r\n' collapses to single Enter
        assert!(matches!(
            seqs[3].as_slice(),
            [
                Operation::KeyPressed(sc1),
                Operation::KeyReleased(sc2),
            ] if *sc1 == SCANCODE_ENTER && *sc2 == SCANCODE_ENTER
        ));
        // '\t' maps to hardware Tab
        assert!(matches!(
            seqs[4].as_slice(),
            [
                Operation::KeyPressed(sc1),
                Operation::KeyReleased(sc2),
            ] if *sc1 == SCANCODE_TAB && *sc2 == SCANCODE_TAB
        ));
        // 'é' uses Unicode press/release
        assert!(matches!(
            seqs[5].as_slice(),
            [
                Operation::UnicodeKeyPressed('é'),
                Operation::UnicodeKeyReleased('é'),
            ]
        ));
    }
}
