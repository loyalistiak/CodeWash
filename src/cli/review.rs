//! Explicit typed confirmation; empty input never grants authority.
use std::io::{self, IsTerminal, Write};
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}
pub fn choose(prompt: &str, choices: &[&str]) -> Result<String, String> {
    if !interactive() {
        return Err("CW_INTERACTION_REQUIRED: use an interactive local terminal".into());
    }
    print!(
        "{} [{}]: ",
        super::render::safe(prompt),
        choices.join(" / ")
    );
    io::stdout().flush().map_err(|_| "owner output closed")?;
    let mut line = String::new();
    let n = io::stdin()
        .read_line(&mut line)
        .map_err(|_| "owner input failed")?;
    if n == 0 {
        return Err("owner session closed".into());
    }
    let value = line.trim();
    if choices.contains(&value) {
        Ok(value.into())
    } else {
        Err("no approval selected".into())
    }
}

pub enum Input {
    Pending,
    Closed,
    Line(String),
}
/// Poll a canonical terminal without a background reader tied to an old gate.
pub fn poll_line(buffer: &mut Vec<u8>) -> Result<Input, crate::domain::identity::IdentityError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let stdin = std::io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let ready = match poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    ) {
        Ok(n) => n,
        Err(rustix::io::Errno::INTR) => return Ok(Input::Pending),
        Err(_) => {
            return Err(crate::domain::validation::invalid(
                "owner terminal poll failed",
            ));
        }
    };
    if ready == 0 {
        return Ok(Input::Pending);
    }
    if fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR) {
        return Ok(Input::Closed);
    }
    let mut byte = [0u8; 1];
    match rustix::io::read(&stdin, &mut byte) {
        Ok(0) => Ok(Input::Closed),
        Ok(_) => {
            if byte[0] == b'\n' {
                let line = String::from_utf8(std::mem::take(buffer)).map_err(|_| {
                    crate::domain::validation::invalid("terminal input must be UTF8")
                })?;
                Ok(Input::Line(line))
            } else {
                if buffer.len() >= 4096 {
                    return Err(crate::domain::validation::invalid(
                        "terminal input exceeds bound",
                    ));
                }
                buffer.push(byte[0]);
                Ok(Input::Pending)
            }
        }
        Err(rustix::io::Errno::INTR) => Ok(Input::Pending),
        Err(_) => Err(crate::domain::validation::invalid(
            "owner terminal read failed",
        )),
    }
}
