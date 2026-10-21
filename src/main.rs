//! Foreground application entry point.
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(codewash::cli::run())
}
