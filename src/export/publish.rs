//! Fresh-destination publication, verification and a separately durable receipt.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Some publication helpers are exercised only by contract tests."
    )
)]
use super::bundle::Bundle;
use crate::domain::{
    identity::{Digest, IdentityError, OperationId, RecordId, Timestamp},
    records::{Actor, ExportDisposition, ExportReceiptPayload, RecordEnvelope, StoredRecord},
    validation::invalid,
};
use rustix::fs::{self as sys, Mode, OFlags, RenameFlags, ResolveFlags};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
fn call<T>(r: Result<T, rustix::io::Errno>) -> Result<T, IdentityError> {
    r.map_err(|_| invalid("no-follow export filesystem operation failed"))
}
fn io<T>(r: std::io::Result<T>) -> Result<T, IdentityError> {
    r.map_err(|_| invalid("export filesystem operation failed"))
}
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);
pub struct Destination {
    parent: File,
    path: PathBuf,
    name: String,
    identity: (u64, u64),
    token: String,
}
impl Destination {
    pub fn new(source: &Path, state: &Path, destination: &Path) -> Result<Self, IdentityError> {
        let original = io(source.canonicalize())?;
        let state = io(state.canonicalize())?;
        let parent = destination.parent().ok_or(IdentityError::InvalidPath)?;
        let fd = call(sys::openat2(
            sys::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        ))?;
        let parent = File::from(fd);
        let m = io(parent.metadata())?;
        if m.mode() & 0o022 != 0 {
            return Err(invalid("export parent is writable by another user"));
        }
        let parent_path = io(destination
            .parent()
            .ok_or(IdentityError::InvalidPath)?
            .canonicalize())?;
        let name = destination
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(IdentityError::InvalidPath)?
            .to_owned();
        let _: crate::domain::identity::RelativePath = name.parse()?;
        if name.contains('/') || name.len() > 200 {
            return Err(IdentityError::InvalidPath);
        }
        let path = parent_path.join(&name);
        if path.starts_with(&original)
            || original.starts_with(&path)
            || path.starts_with(&state)
            || state.starts_with(&path)
        {
            return Err(invalid(
                "export destination intersects original source or private evidence",
            ));
        }
        let token = format!(
            "destination-{}",
            Digest::of_bytes(format!("{}:{}:{}", m.dev(), m.ino(), path.display()).as_bytes())
        );
        let d = Self {
            parent,
            path,
            name,
            identity: (m.dev(), m.ino()),
            token,
        };
        d.check()?;
        Ok(d)
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn check(&self) -> Result<(), IdentityError> {
        let m = io(fs::symlink_metadata(
            self.path.parent().ok_or(IdentityError::InvalidPath)?,
        ))?;
        if !m.is_dir() || (m.dev(), m.ino()) != self.identity || m.mode() & 0o022 != 0 {
            return Err(invalid("export destination parent changed"));
        }
        match sys::statat(
            &self.parent,
            self.name.as_str(),
            sys::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => Ok(()),
            _ => Err(invalid("export destination already exists")),
        }
    }
}
fn parent_for(root: &File, path: &str) -> Result<(File, String), IdentityError> {
    let (prefix, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = if prefix.is_empty() {
        io(root.try_clone())?
    } else {
        File::from(call(sys::openat2(
            root,
            prefix,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        ))?)
    };
    Ok((parent, name.to_owned()))
}
fn write_file(root: &File, path: &str, bytes: &[u8], exec: bool) -> Result<(), IdentityError> {
    let (parent, name) = parent_for(root, path)?;
    let mut file = File::from(call(sys::openat2(
        &parent,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        RESOLVE,
    ))?);
    io(file.write_all(bytes))?;
    io(file.set_permissions(fs::Permissions::from_mode(if exec { 0o500 } else { 0o400 })))?;
    io(file.sync_all())?;
    io(parent.sync_all())
}
pub struct PublishedExport {
    path: PathBuf,
    receipt: StoredRecord<ExportReceiptPayload>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicationLocator {
    pub operation: OperationId,
    pub path: PathBuf,
    pub parent_device: u64,
    pub parent_inode: u64,
    pub token: String,
}
impl Destination {
    pub(crate) fn locator(&self, operation: OperationId) -> PublicationLocator {
        PublicationLocator {
            operation,
            path: self.path.clone(),
            parent_device: self.identity.0,
            parent_inode: self.identity.1,
            token: self.token.clone(),
        }
    }
}
impl PublicationLocator {
    pub fn recover(&self) -> Result<PublishedExport, IdentityError> {
        let parent = self.path.parent().ok_or(IdentityError::InvalidPath)?;
        let m = io(fs::symlink_metadata(parent))?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || (m.dev(), m.ino()) != (self.parent_device, self.parent_inode)
            || self.token
                != format!(
                    "destination-{}",
                    Digest::of_bytes(
                        format!("{}:{}:{}", m.dev(), m.ino(), self.path.display()).as_bytes()
                    )
                )
        {
            return Err(invalid("publication locator identity changed"));
        }
        let proof = super::verify::inspect(&self.path, true)?;
        let receipt = proof
            .receipt_record
            .ok_or(invalid("completed publication receipt unavailable"))?;
        if receipt.record().payload().operation_id != self.operation
            || receipt.record().payload().destination_token != self.token
        {
            return Err(invalid("publication locator does not bind receipt"));
        }
        let result = PublishedExport {
            path: self.path.clone(),
            receipt,
        };
        result.verify()?;
        Ok(result)
    }
}
impl PublishedExport {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn receipt(&self) -> &StoredRecord<ExportReceiptPayload> {
        &self.receipt
    }
    pub fn verify(&self) -> Result<(), IdentityError> {
        let proof = super::verify::inspect(&self.path, true)?;
        if proof.output_artifact_hash != self.receipt.record().payload().output_artifact_hash
            || proof.receipt_ref != Some(self.receipt.reference())
            || proof.manifest_ref != self.receipt.record().payload().manifest_ref
        {
            return Err(invalid("published export identity changed"));
        }
        Ok(())
    }
}
pub fn publish(
    bundle: &Bundle,
    destination: Destination,
    operation: OperationId,
    receipt_id: RecordId,
    publisher: Actor,
    mut guard: impl FnMut() -> Result<Timestamp, IdentityError>,
) -> Result<PublishedExport, IdentityError> {
    guard()?;
    destination.check()?;
    let staging_name = format!(".codewash-export-{operation}");
    call(sys::mkdirat(
        &destination.parent,
        staging_name.as_str(),
        Mode::RUSR | Mode::WUSR | Mode::XUSR,
    ))?;
    let staging = File::from(call(sys::openat2(
        &destination.parent,
        staging_name.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    ))?);
    let staging_path = destination
        .path
        .parent()
        .ok_or(IdentityError::InvalidPath)?
        .join(&staging_name);
    for directory in &bundle.directories {
        guard()?;
        let (parent, name) = parent_for(&staging, directory.as_str())?;
        call(sys::mkdirat(
            &parent,
            name.as_str(),
            Mode::RUSR | Mode::WUSR | Mode::XUSR,
        ))?;
        io(parent.sync_all())?;
    }
    for (path, bytes) in &bundle.files {
        guard()?;
        write_file(
            &staging,
            path.as_str(),
            bytes,
            bundle.executable.contains(path),
        )?;
    }
    io(staging.sync_all())?;
    io(destination.parent.sync_all())?;
    let proof = super::verify::inspect(&staging_path, false)?;
    if proof.output_artifact_hash != bundle.manifest.record().payload().output_artifact_hash
        || proof.manifest_ref != bundle.manifest.reference()
    {
        return Err(invalid("staged export differs from prepared manifest"));
    }
    guard()?;
    destination.check()?;
    call(sys::renameat_with(
        &destination.parent,
        staging_name.as_str(),
        &destination.parent,
        destination.name.as_str(),
        RenameFlags::NOREPLACE,
    ))?;
    io(destination.parent.sync_all())?;
    // Publication happened. Any subsequent error remains uncertain until a new
    // attempt/reconciliation; no directory name or rename success implies receipt.
    guard()?;
    super::verify::inspect(&destination.path, false)?;
    let at = guard()?;
    let receipt = StoredRecord::new(RecordEnvelope::new(
        receipt_id,
        bundle.manifest.record().run_id(),
        at,
        None,
        ExportReceiptPayload {
            operation_id: operation,
            manifest_ref: bundle.manifest.reference(),
            output_artifact_hash: proof.output_artifact_hash,
            destination_token: destination.token.clone(),
            verified_at: at,
            publisher,
            disposition: ExportDisposition::AcceptedUnderPolicy,
        },
    )?)?;
    write_file(
        &staging,
        "evidence/export-receipt.json",
        &super::bundle::canonical(&receipt)?,
        false,
    )?;
    io(staging.sync_all())?;
    io(destination.parent.sync_all())?;
    let published = PublishedExport {
        path: destination.path,
        receipt,
    };
    published.verify()?;
    guard()?;
    Ok(published)
}
