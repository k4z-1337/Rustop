//! Reusable Command Snippets & Hardware Keystroke Macros.
//!
//! Snippets execute through Rustop's hardware scancode typer so they work everywhere —
//! PowerShell, Command Prompt, Linux SSH windows inside RDP, UAC dialogs, and Windows lock screens.
//!
//! Supported macro tokens (case-insensitive):
//! - `{ENTER}`, `{TAB}`, `{ESC}`
//! - `{WAIT:500}` or `{SLEEP:500}` (delay in milliseconds, clamped `10..=10000`)
//! - `{WIN+R}`, `{CTRL+C}`, `{CTRL+V}`, `{CTRL+A}`, `{CTRL+L}`, `{ALT+F4}`

use ironrdp::input::{Operation, Scancode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::keymap::{
    SCANCODE_C, SCANCODE_ENTER, SCANCODE_ESC, SCANCODE_F4, SCANCODE_LALT, SCANCODE_LCTRL,
    SCANCODE_LWIN, SCANCODE_TAB, SCANCODE_V, text_to_rdp_keystrokes,
};

const SCANCODE_A: Scancode = Scancode::from_u8(false, 0x1E);
const SCANCODE_L: Scancode = Scancode::from_u8(false, 0x26);
const SCANCODE_R: Scancode = Scancode::from_u8(false, 0x13);

/// Persisted user command snippet or keystroke macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CommandSnippet {
    pub id: Uuid,
    pub name: String,
    pub body: String,
    pub description: String,
}

impl Default for CommandSnippet {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            body: String::new(),
            description: String::new(),
        }
    }
}

/// Starter snippets pre-populated for new installs (fully editable/deletable).
pub fn default_snippets() -> Vec<CommandSnippet> {
    vec![
        CommandSnippet {
            id: Uuid::new_v4(),
            name: "Open PowerShell".to_owned(),
            body: "{WIN+R}{WAIT:350}powershell{ENTER}".to_owned(),
            description: "Opens Windows PowerShell via Run dialog".to_owned(),
        },
        CommandSnippet {
            id: Uuid::new_v4(),
            name: "System & Network Info".to_owned(),
            body: "hostname && whoami && ipconfig /all{ENTER}".to_owned(),
            description: "Prints hostname, current user, and IP configuration".to_owned(),
        },
        CommandSnippet {
            id: Uuid::new_v4(),
            name: "Restart Explorer".to_owned(),
            body: "taskkill /f /im explorer.exe && start explorer.exe{ENTER}".to_owned(),
            description: "Restarts frozen Windows Explorer shell".to_owned(),
        },
    ]
}

/// One atomic execution step of a parsed snippet macro.
#[derive(Debug)]
pub enum MacroStep {
    Keys(Vec<Operation>),
    SleepMs(u64),
}

/// Parses a snippet macro string into paced RDP keystroke and sleep steps.
pub fn parse_macro_steps(body: &str, max_steps: usize) -> Vec<MacroStep> {
    let mut steps = Vec::new();
    let mut rest = body;
    let mut plain_buf = String::new();

    let flush_plain = |buf: &mut String, out: &mut Vec<MacroStep>| {
        if buf.is_empty() || out.len() >= max_steps {
            buf.clear();
            return;
        }
        let budget = max_steps.saturating_sub(out.len());
        for seq in text_to_rdp_keystrokes(buf, budget) {
            out.push(MacroStep::Keys(seq));
        }
        buf.clear();
    };

    while !rest.is_empty() && steps.len() < max_steps {
        if rest.starts_with('{')
            && let Some(close_idx) = rest.find('}')
        {
            let token = &rest[1..close_idx];
            if let Some(step) = parse_token(token) {
                flush_plain(&mut plain_buf, &mut steps);
                if steps.len() < max_steps {
                    steps.push(step);
                }
                rest = &rest[close_idx + 1..];
                continue;
            }
        }
        let mut chars = rest.chars();
        if let Some(ch) = chars.next() {
            plain_buf.push(ch);
            rest = chars.as_str();
        }
    }
    flush_plain(&mut plain_buf, &mut steps);
    steps
}

fn parse_token(raw: &str) -> Option<MacroStep> {
    let up = raw.trim().to_ascii_uppercase();
    if let Some(ms_str) = up
        .strip_prefix("WAIT:")
        .or_else(|| up.strip_prefix("SLEEP:"))
        && let Ok(ms) = ms_str.trim().parse::<u64>()
    {
        return Some(MacroStep::SleepMs(ms.clamp(10, 10_000)));
    }
    let ops = match up.as_str() {
        "ENTER" | "RETURN" => vec![
            Operation::KeyPressed(SCANCODE_ENTER),
            Operation::KeyReleased(SCANCODE_ENTER),
        ],
        "TAB" => vec![
            Operation::KeyPressed(SCANCODE_TAB),
            Operation::KeyReleased(SCANCODE_TAB),
        ],
        "ESC" | "ESCAPE" => vec![
            Operation::KeyPressed(SCANCODE_ESC),
            Operation::KeyReleased(SCANCODE_ESC),
        ],
        "WIN+R" => vec![
            Operation::KeyPressed(SCANCODE_LWIN),
            Operation::KeyPressed(SCANCODE_R),
            Operation::KeyReleased(SCANCODE_R),
            Operation::KeyReleased(SCANCODE_LWIN),
        ],
        "CTRL+C" => chord(SCANCODE_LCTRL, SCANCODE_C),
        "CTRL+V" => chord(SCANCODE_LCTRL, SCANCODE_V),
        "CTRL+A" => chord(SCANCODE_LCTRL, SCANCODE_A),
        "CTRL+L" => chord(SCANCODE_LCTRL, SCANCODE_L),
        "ALT+F4" => chord(SCANCODE_LALT, SCANCODE_F4),
        _ => return None,
    };
    Some(MacroStep::Keys(ops))
}

fn chord(modifier: Scancode, key: Scancode) -> Vec<Operation> {
    vec![
        Operation::KeyPressed(modifier),
        Operation::KeyPressed(key),
        Operation::KeyReleased(key),
        Operation::KeyReleased(modifier),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macro_tokens_sleeps_and_literal_braces() {
        let steps = parse_macro_steps("{WIN+R}{WAIT:250}cmd{ENTER}{unknown}", 100);
        // WIN+R (1) + WAIT:250 (1) + c,m,d (3) + ENTER (1) + "{unknown}" (9) = 15 steps
        assert_eq!(steps.len(), 15);
        assert!(matches!(steps[0], MacroStep::Keys(ref k) if k.len() == 4));
        assert!(matches!(steps[1], MacroStep::SleepMs(250)));
        assert!(matches!(steps[5], MacroStep::Keys(ref k) if k.len() == 2));
    }
}
