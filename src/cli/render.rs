//! Plain terminal output escapes source-controlled control and direction marks.
use crate::domain::cli::CliMessage;
use std::io::Write;
pub fn safe(text: &str) -> String {
    text.chars().flat_map(|c|{if c.is_control()&&!matches!(c,'\n'|'\t')||matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}') {c.escape_unicode().to_string()}else{c.to_string()}.chars().collect::<Vec<_>>()}).collect()
}
pub fn label(text: &str) -> String {
    text.chars().map(|c|if c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}'){c.escape_unicode().to_string()}else{c.to_string()}).collect()
}
pub fn write(m: &CliMessage, mut out: impl Write) -> std::io::Result<()> {
    if let Some(s) = m.stage {
        writeln!(
            out,
            "[{s}{}] {}",
            m.outcome.map(|o| format!("/{o}")).unwrap_or_default(),
            safe(&m.message)
        )?;
    } else {
        writeln!(out, "{}", safe(&m.message))?;
    }
    if let Some(code) = &m.code {
        writeln!(out, "Code: {}", safe(code))?;
    }
    if let Some(a) = &m.next_action {
        writeln!(out, "Next: {}", safe(a))?;
    }
    for s in &m.limitations {
        writeln!(out, "Limitation: {}", safe(s))?;
    }
    out.flush()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_escape_and_bidi_cannot_spoof_owner_prompts() {
        let s = safe("a\x1b[2J\u{202e}z");
        assert!(!s.contains('\x1b'));
        assert!(!s.contains('\u{202e}'));
    }
}
