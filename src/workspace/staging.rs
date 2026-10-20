//! Whole-plan replacement staging and revision promotion.
//!
//! Materialize verified bytes into a fresh private revision outside the source.
//! All files are newly created, never linked to the source. Synchronize and seal
//! the revision, then verify it again before the journal can promote it. Runtime
//! filesystem qualification and cross-process writer ownership remain adapters.
#![expect(dead_code, reason = "Workflow composition is under construction.")]
use crate::{
    domain::{
        artifact::{ArtifactManifest, Entry},
        identity::{IdentityError, OperationId},
    },
    wash::plan::VerifiedPlan,
};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub enum StageError {
    Io(std::io::Error),
    Integrity(IdentityError),
}
impl From<std::io::Error> for StageError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<IdentityError> for StageError {
    fn from(e: IdentityError) -> Self {
        Self::Integrity(e)
    }
}
pub struct StagingRoot {
    path: PathBuf,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}
pub struct Candidate {
    path: PathBuf,
    manifest: ArtifactManifest,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}
impl Candidate {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }
    pub fn verify(&self) -> Result<(), StageError> {
        #[cfg(not(unix))]
        return Err(IdentityError::InvalidDocument(
            "staging requires the supported Unix filesystem adapter",
        )
        .into());
        #[cfg(unix)]
        {
            let root = fs::symlink_metadata(&self.path)?;
            if !root.is_dir()
                || root.dev() != self.device
                || root.ino() != self.inode
                || root.mode() & 0o222 != 0
            {
                return Err(IdentityError::InvalidDocument(
                    "staging root identity or immutability changed",
                )
                .into());
            }
            let mut stack = vec![self.path.clone()];
            let mut entries = vec![];
            while let Some(dir) = stack.pop() {
                for item in fs::read_dir(&dir)? {
                    let item = item?;
                    let path = item.path();
                    let relative = path
                        .strip_prefix(&self.path)
                        .map_err(|_| IdentityError::InvalidPath)?
                        .to_str()
                        .ok_or(IdentityError::InvalidPath)?
                        .parse()?;
                    let m = fs::symlink_metadata(&path)?;
                    if m.file_type().is_symlink() || m.mode() & 0o222 != 0 {
                        return Err(IdentityError::InvalidDocument(
                            "writable or linked staging entry",
                        )
                        .into());
                    }
                    if m.is_dir() {
                        entries.push(Entry::Directory { path: relative });
                        stack.push(path);
                    } else if m.is_file() && m.nlink() == 1 {
                        entries.push(Entry::from_bytes(
                            relative,
                            &fs::read(path)?,
                            m.mode() & 0o111 != 0,
                        ));
                    } else {
                        return Err(IdentityError::InvalidDocument(
                            "unsupported staging entry or hard link",
                        )
                        .into());
                    }
                }
            }
            if ArtifactManifest::new(entries)? != self.manifest {
                return Err(IdentityError::InvalidDocument(
                    "staged artifact differs from the exact expected manifest",
                )
                .into());
            }
            Ok(())
        }
    }
}
impl StagingRoot {
    pub fn new(state_root: &Path, source_root: &Path) -> Result<Self, StageError> {
        #[cfg(not(unix))]
        {
            let _ = (state_root, source_root);
            return Err(IdentityError::InvalidDocument(
                "staging requires Unix private filesystem semantics",
            )
            .into());
        }
        #[cfg(unix)]
        {
            let metadata = fs::symlink_metadata(state_root)?;
            if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
                return Err(IdentityError::InvalidDocument(
                    "state root must be a private real directory",
                )
                .into());
            }
            let path = state_root.canonicalize()?;
            let source = source_root.canonicalize()?;
            if path.starts_with(&source) || source.starts_with(&path) {
                return Err(IdentityError::InvalidDocument(
                    "state and source trees must be disjoint",
                )
                .into());
            }
            Ok(Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }
    }
    pub fn stage(
        &self,
        operation: OperationId,
        plan: &VerifiedPlan,
    ) -> Result<Candidate, StageError> {
        #[cfg(not(unix))]
        {
            let _ = (operation, plan);
            return Err(IdentityError::InvalidDocument(
                "staging requires Unix private filesystem semantics",
            )
            .into());
        }
        #[cfg(unix)]
        {
            let parent = fs::symlink_metadata(&self.path)?;
            if !parent.is_dir()
                || parent.mode() & 0o077 != 0
                || parent.dev() != self.device
                || parent.ino() != self.inode
            {
                return Err(IdentityError::InvalidDocument(
                    "private staging parent identity changed",
                )
                .into());
            }
            let path = self.path.join(operation.to_string());
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            let root = fs::symlink_metadata(&path)?;
            if root.uid() != parent.uid() {
                return Err(IdentityError::InvalidDocument(
                    "state root is not owned by the staging writer",
                )
                .into());
            }
            let mut directories = vec![path.clone()];
            for entry in plan.manifest().entries() {
                let destination = path.join(entry.path().as_str());
                match entry {
                    Entry::Directory { .. } => {
                        fs::DirBuilder::new().mode(0o700).create(&destination)?;
                        directories.push(destination);
                    }
                    Entry::File {
                        path: relative,
                        executable,
                        ..
                    } => {
                        let bytes = plan
                            .files()
                            .get(relative)
                            .ok_or(IdentityError::MissingBlob)?;
                        let mut file = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&destination)?;
                        file.write_all(bytes)?;
                        file.set_permissions(fs::Permissions::from_mode(if *executable {
                            0o500
                        } else {
                            0o400
                        }))?;
                        file.sync_all()?;
                    }
                }
            }
            for directory in directories.into_iter().rev() {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o500))?;
                File::open(directory)?.sync_all()?;
            }
            File::open(&self.path)?.sync_all()?;
            let candidate = Candidate {
                path,
                manifest: plan.manifest().clone(),
                device: root.dev(),
                inode: root.ino(),
            };
            candidate.verify()?;
            Ok(candidate)
        }
    }
}
