//! Command parsing and terminal interaction.

pub(crate) mod args;
pub(crate) mod json;
pub(crate) mod render;
pub(crate) mod review;

/// Execute the Linux foreground CLI. Arguments never supply effect authority.
pub fn run() -> u8 {
    #[cfg(target_os = "linux")]
    {
        let mut args = Vec::new();
        for s in std::env::args_os().skip(1) {
            let Some(s) = s.to_str() else {
                eprintln!("CodeWash arguments must use UTF-8.");
                return 2;
            };
            args.push(s.to_owned());
        }
        crate::bootstrap::entry(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("This release requires Linux x86_64.");
        2
    }
}

#[doc(hidden)]
pub fn schemas(path: &std::path::Path, check: bool) -> Result<(), String> {
    crate::domain::schema::write(path, check)
}
#[doc(hidden)]
pub fn model_assets(path: &std::path::Path) -> Result<(), String> {
    crate::domain::schema::model_assets(path)
}
