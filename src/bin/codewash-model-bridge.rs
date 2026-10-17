//! Entry point for the isolated model transport.

fn main() -> std::process::ExitCode {
    eprintln!("The CodeWash model bridge is not available in this development build.");
    std::process::ExitCode::from(2)
}
