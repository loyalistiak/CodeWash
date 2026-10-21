//! Private content-addressed bytes, synchronized before database references.
//!
//! Existing objects are verified, never overwritten. Interrupted unreferenced
//! writes may remain; recovery never treats their presence as successful effects.
use crate::domain::{
    artifact::{ArtifactManifest, Entry},
    identity::{Digest, IdentityError},
};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}
pub(crate) fn io<T>(result: std::io::Result<T>) -> Result<T, IdentityError> {
    result.map_err(|_| invalid("private evidence filesystem operation failed"))
}
pub(crate) fn private_directory(path: &Path) -> Result<(), IdentityError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(invalid(
            "evidence storage requires supported Unix filesystem semantics",
        ))
    }
    #[cfg(unix)]
    {
        let m = io(fs::symlink_metadata(path))?;
        if !m.is_dir() || m.mode() & 0o077 != 0 {
            return Err(invalid("evidence directory is not private and real"));
        }
        Ok(())
    }
}
pub(crate) fn private_file(path: &Path) -> Result<(), IdentityError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(invalid(
            "evidence storage requires Unix file ownership checks",
        ))
    }
    #[cfg(unix)]
    {
        let m = io(fs::symlink_metadata(path))?;
        let parent = io(fs::metadata(
            path.parent().ok_or(IdentityError::InvalidPath)?,
        ))?;
        if !m.is_file() || m.nlink() != 1 || m.mode() & 0o077 != 0 || m.uid() != parent.uid() {
            return Err(invalid(
                "evidence file has unsafe type, links, permissions or owner",
            ));
        }
        Ok(())
    }
}
pub(crate) fn create_private(path: &Path) -> Result<File, IdentityError> {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    io(options.open(path))
}
pub(crate) fn sync_directory(path: &Path) -> Result<(), IdentityError> {
    io(io(File::open(path))?.sync_all())
}

pub struct BlobStore {
    root: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}
impl BlobStore {
    pub fn open(state: &Path, create: bool) -> Result<Self, IdentityError> {
        private_directory(state)?;
        let root = state.join("blobs");
        if create {
            #[cfg(unix)]
            io(fs::DirBuilder::new().mode(0o700).create(&root))?;
            #[cfg(not(unix))]
            return Err(invalid("unsupported evidence filesystem"));
            sync_directory(state)?;
        }
        private_directory(&root)?;
        let root = io(root.canonicalize())?;
        #[cfg(unix)]
        let m = io(fs::metadata(&root))?;
        Ok(Self {
            root,
            #[cfg(unix)]
            identity: (m.dev(), m.ino()),
        })
    }
    fn check_root(&self) -> Result<(), IdentityError> {
        private_directory(&self.root)?;
        #[cfg(unix)]
        {
            let m = io(fs::metadata(&self.root))?;
            if (m.dev(), m.ino()) != self.identity {
                return Err(invalid("blob directory identity changed"));
            }
        }
        Ok(())
    }
    pub fn put(&self, hash: Digest, bytes: &[u8]) -> Result<(), IdentityError> {
        self.check_root()?;
        if Digest::of_bytes(bytes) != hash {
            return Err(IdentityError::DigestMismatch);
        }
        let path = self.root.join(hash.to_string().replace("sha256:", ""));
        if path
            .try_exists()
            .map_err(|_| invalid("cannot inspect blob object"))?
        {
            if self.read(hash)? != bytes {
                return Err(IdentityError::DigestMismatch);
            }
            return Ok(());
        }
        let mut f = create_private(&path)?;
        io(f.write_all(bytes))?;
        #[cfg(unix)]
        io(f.set_permissions(fs::Permissions::from_mode(0o400)))?;
        io(f.sync_all())?;
        sync_directory(&self.root)?;
        self.read(hash).map(|_| ())
    }
    pub fn read(&self, hash: Digest) -> Result<Vec<u8>, IdentityError> {
        self.check_root()?;
        let path = self.root.join(hash.to_string().replace("sha256:", ""));
        private_file(&path)?;
        #[cfg(unix)]
        if io(fs::metadata(&path))?.mode() & 0o222 != 0 {
            return Err(invalid("blob object is writable"));
        }
        let bytes = io(fs::read(path))?;
        if Digest::of_bytes(&bytes) != hash {
            return Err(IdentityError::DigestMismatch);
        }
        Ok(bytes)
    }
    pub fn remove_orphan(&self, hash: Digest) -> Result<(), IdentityError> {
        self.check_root()?;
        self.read(hash)?;
        io(fs::remove_file(
            self.root
                .join(hash.to_string().trim_start_matches("sha256:")),
        ))?;
        sync_directory(&self.root)
    }
    pub fn inventory(&self) -> Result<Vec<Digest>, IdentityError> {
        self.check_root()?;
        let mut out = vec![];
        for e in io(fs::read_dir(&self.root))? {
            let e = io(e)?;
            let name = e.file_name();
            let name = name.to_str().ok_or(IdentityError::InvalidDigest)?;
            let hash: Digest = format!("sha256:{name}").parse()?;
            private_file(&e.path())?;
            out.push(hash);
        }
        out.sort();
        Ok(out)
    }
    pub fn verify_manifest(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        for e in manifest.entries() {
            if let Entry::File {
                blob_hash,
                size_bytes,
                ..
            } = e
            {
                let b = self.read(*blob_hash)?;
                if b.len() as u64 != size_bytes.get() {
                    return Err(IdentityError::BlobSizeMismatch);
                }
            }
        }
        Ok(())
    }
}
