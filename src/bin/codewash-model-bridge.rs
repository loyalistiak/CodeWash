//! One-request transport inside the managed inference namespace.
fn main() -> std::process::ExitCode {
    match codewash::bridge::run_stdio() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("CodeWash model bridge: {error}");
            std::process::ExitCode::from(2)
        }
    }
}
