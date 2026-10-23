//! F157: Private presentation settings. No policy, model or authority fields.

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Dark,
    Light,
    System,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub schema_version: String,
    pub theme: Theme,
    pub sidebar_collapsed: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            schema_version: "codewash.preferences/0.1.0".into(),
            theme: Theme::System,
            sidebar_collapsed: false,
        }
    }
}

pub struct PreferenceStore {
    path: PathBuf,
}

impl PreferenceStore {
    pub fn new(state: PathBuf) -> Self {
        Self {
            path: state.join("desktop-preferences.json"),
        }
    }

    pub fn read(&self) -> io::Result<Preferences> {
        if !self.path.try_exists()? {
            return Ok(Preferences::default());
        }
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
            || meta.len() > 4096
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Preferences file is not private",
            ));
        }
        let value: Preferences = serde_json::from_slice(&fs::read(&self.path)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Self::validate(&value)?;
        Ok(value)
    }

    pub fn write(&self, value: Preferences) -> io::Result<Preferences> {
        Self::validate(&value)?;
        // A stale or untrusted temporary file blocks the write instead of being reused.
        let temp = self
            .path
            .with_extension(format!("{}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let result = (|| {
            file.write_all(&serde_json::to_vec(&value).map_err(io::Error::other)?)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            fs::File::open(self.path.parent().expect("preference parent"))?.sync_all()?;
            Ok::<(), io::Error>(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result?;
        Ok(value)
    }

    fn validate(value: &Preferences) -> io::Result<()> {
        if value.schema_version != "codewash.preferences/0.1.0" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unsupported preference version",
            ));
        }
        Ok(())
    }
}
