//! Restricted, one-request inference namespace executable.
fn main() -> std::process::ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--version"] {
        println!("codewash-model-bridge {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if !args.is_empty() {
        eprintln!("The internal bridge accepts one framed stdin request.");
        return std::process::ExitCode::from(2);
    }
    match codewash::bridge::run_stdio() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::from(3)
        }
    }
}
