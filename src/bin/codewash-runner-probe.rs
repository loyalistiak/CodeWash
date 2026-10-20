//! Fixed guest-side measurements for the managed CodeWash runner.
#![forbid(unsafe_code)]

#[path = "../platform/probe.rs"]
mod probe;

fn main() {
    if let Err(message) = probe::entry(std::env::args().skip(1).collect()) {
        eprintln!("{message}");
        std::process::exit(2);
    }
}
