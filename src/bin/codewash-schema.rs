//! Reproducible build-time schema and fixed adapter asset generation.
fn main() -> std::process::ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let a = args.iter().map(String::as_str).collect::<Vec<_>>();
    let result = match a.as_slice() {
        [] => codewash::cli::schemas(std::path::Path::new("schemas/0.1.0"), false),
        ["--check"] => codewash::cli::schemas(std::path::Path::new("schemas/0.1.0"), true),
        ["--check", path] => codewash::cli::schemas(std::path::Path::new(path), true),
        ["--model-assets", path] => codewash::cli::model_assets(std::path::Path::new(path)),
        [path] if !path.starts_with('-') => {
            codewash::cli::schemas(std::path::Path::new(path), false)
        }
        _ => Err("Usage: codewash-schema [--check] [DIRECTORY] | --model-assets DIRECTORY".into()),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::from(2)
        }
    }
}
