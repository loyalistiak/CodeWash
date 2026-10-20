//! Bounded, two-pass capture of selected source into immutable manifests/blobs.
//!
//! Inventory preserves explicit exclusions, including untraversed subtrees.
//! STABLE means the two observed inventories, metadata and selected bytes agree;
//! filesystem qualification remains separate from this observation.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground capture composition is pending.")
)]
use crate::domain::{
    artifact::{ArtifactManifest, CaptureInventory, Entry, InventoryDisposition, InventoryItem},
    error::BuiltinReason,
    identity::{Digest, IdentityError, RecordId, RunId, Timestamp},
    records::{
        CapturePayload, PathSelector, RecordEnvelope, SourceKind, SourceKindBasis, SourceStability,
        StoredRecord,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
pub struct CaptureLimits {
    pub max_files: u64,
    pub max_bytes: u64,
    pub max_entries: usize,
    pub max_depth: usize,
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{
            ffi::OsStringExt,
            fs::{DirBuilderExt, PermissionsExt, symlink},
        },
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    pub struct Temp {
        pub root: PathBuf,
        pub source: PathBuf,
        pub state: PathBuf,
    }
    impl Temp {
        pub fn new() -> Self {
            let root = loop {
                let p = std::env::temp_dir().join(format!(
                    "codewash-capture-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&p) {
                    Ok(()) => break p,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("{e}"),
                }
            };
            let source = root.join("source");
            let state = root.join("state");
            for p in [&source, &state] {
                fs::DirBuilder::new().mode(0o700).create(p).unwrap();
            }
            Self {
                root,
                source,
                state,
            }
        }
        pub fn write(&self, path: &str, bytes: &[u8]) {
            let p = self.source.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, bytes).unwrap();
        }
        pub fn capture(&self) -> CapturedSource {
            capture(&self.source, &selector(), &limits(), || Ok(())).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    pub fn selector() -> PathSelector {
        PathSelector {
            include: vec![],
            exclude: vec![],
        }
    }
    pub fn limits() -> CaptureLimits {
        CaptureLimits {
            max_files: 20,
            max_bytes: 65536,
            max_entries: 100,
            max_depth: 10,
        }
    }
    #[test]
    fn capture_preserves_exact_bytes_directories_executable_bits_and_unknown_origin() {
        let t = Temp::new();
        t.write("src/a.rs", b"// marker\r\nfn main() {}\r\n");
        t.write("data.bin", b"\0\xff");
        fs::create_dir(t.source.join("empty")).unwrap();
        fs::set_permissions(t.source.join("src/a.rs"), fs::Permissions::from_mode(0o500)).unwrap();
        let source = t.capture();
        assert_eq!(source.manifest().entries().len(), 4);
        assert_eq!(source.blobs().len(), 2);
        let before = fs::read(t.source.join("src/a.rs")).unwrap();
        assert!(matches!(
            source.manifest().entry(&"src/a.rs".parse().unwrap()),
            Some(Entry::File {
                executable: true,
                ..
            })
        ));
        let record = source
            .record(
                crate::wash::plan::tests::run_id(),
                crate::wash::plan::tests::id(60),
                crate::wash::plan::tests::now(0),
            )
            .unwrap();
        assert_eq!(record.record().payload().source_kind(), SourceKind::Unknown);
        record
            .record()
            .payload()
            .verify_manifest(source.manifest())
            .unwrap();
        assert_eq!(fs::read(t.source.join("src/a.rs")).unwrap(), before);
    }
    #[test]
    fn capture_records_git_and_explicit_subtree_exclusions_without_reading_them() {
        let t = Temp::new();
        t.write("src/a.rs", b"a");
        t.write("src/b.rs", b"b");
        t.write(".git/private", b"secret");
        t.write("skip/private", b"secret");
        symlink("/does/not/exist", t.source.join(".git/link")).unwrap();
        let selection = PathSelector {
            include: vec!["src/a.rs".into()],
            exclude: vec!["skip".into()],
        };
        let source = capture(&t.source, &selection, &limits(), || Ok(())).unwrap();
        assert_eq!(source.manifest().entries().len(), 2);
        let excluded = source
            .inventory()
            .excluded_items()
            .map(|x| x.path().as_str())
            .collect::<Vec<_>>();
        assert_eq!(excluded, vec![".git", "skip", "src/b.rs"]);
        assert!(
            !source
                .inventory()
                .items()
                .iter()
                .any(|i| i.path().as_str() == ".git/private")
        );
    }
    #[test]
    fn capture_rejects_selected_symlinks_hardlinks_and_special_files() {
        for mode in 0..3 {
            let t = Temp::new();
            t.write("a.rs", b"source");
            match mode {
                0 => symlink(t.source.join("a.rs"), t.source.join("alias")).unwrap(),
                1 => fs::hard_link(t.source.join("a.rs"), t.source.join("alias")).unwrap(),
                _ => {
                    rustix::fs::mknodat(
                        rustix::fs::CWD,
                        t.source.join("pipe"),
                        rustix::fs::FileType::Fifo,
                        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                        0,
                    )
                    .unwrap();
                }
            }
            assert!(capture(&t.source, &selector(), &limits(), || Ok(())).is_err());
        }
    }
    #[test]
    fn capture_rejects_root_symlinks_invalid_native_names_and_unsupported_capabilities() {
        let t = Temp::new();
        t.write("a.rs", b"x");
        let alias = t.root.join("alias");
        symlink(&t.source, &alias).unwrap();
        assert!(capture(&alias, &selector(), &limits(), || Ok(())).is_err());
        fs::write(
            t.source.join(std::ffi::OsString::from_vec(vec![b'x', 255])),
            b"x",
        )
        .unwrap();
        assert!(capture(&t.source, &selector(), &limits(), || Ok(())).is_err());
    }
    #[test]
    fn capture_stops_for_file_byte_entry_depth_empty_scope_and_guard_limits() {
        for mode in 0..6 {
            let t = Temp::new();
            t.write("sub/a.rs", b"abc");
            let mut cap = limits();
            let mut scope = selector();
            match mode {
                0 => cap.max_files = 0,
                1 => cap.max_bytes = 2,
                2 => cap.max_entries = 0,
                3 => cap.max_depth = 0,
                4 => scope.include = vec!["missing".into()],
                _ => {}
            }
            let got = capture(&t.source, &scope, &cap, || {
                if mode == 5 {
                    Err(IdentityError::InvalidDocument("cancelled"))
                } else {
                    Ok(())
                }
            });
            assert!(got.is_err(), "{mode}");
        }
    }
    #[test]
    fn capture_detects_changed_bytes_and_added_paths_between_passes() {
        for mode in 0..2 {
            let t = Temp::new();
            t.write("a.rs", b"before");
            let got = capture_observed(
                &t.source,
                &selector(),
                &limits(),
                || Ok(()),
                || {
                    if mode == 0 {
                        t.write("a.rs", b"changed bytes")
                    } else {
                        t.write("new.rs", b"new")
                    }
                },
            );
            assert!(got.is_err());
        }
    }
    #[test]
    fn source_directory_swap_cannot_redirect_reads_outside_open_root() {
        use super::super::filesystem::native::SourceRoot;
        let t = Temp::new();
        t.write("sub/a.rs", b"authorized");
        let outside = t.root.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("a.rs"), b"forbidden").unwrap();
        let root = SourceRoot::open(&t.source).unwrap();
        let nodes = root.scan(100, 10, |_| false, &mut || Ok(())).unwrap();
        let node = &nodes[&"sub/a.rs".parse().unwrap()];
        fs::rename(t.source.join("sub"), t.source.join("old")).unwrap();
        symlink(&outside, t.source.join("sub")).unwrap();
        assert!(root.read(node, 100, &mut || Ok(())).is_err());
        assert_eq!(fs::read(outside.join("a.rs")).unwrap(), b"forbidden");
    }
    #[test]
    fn capture_identity_is_deterministic_across_host_locations() {
        let a = Temp::new();
        let b = Temp::new();
        for t in [&a, &b] {
            t.write("é.rs", b"bytes\r\n");
        }
        assert_eq!(a.capture().manifest(), b.capture().manifest());
    }
}
pub struct CapturedSource {
    manifest: ArtifactManifest,
    blobs: BTreeMap<Digest, Vec<u8>>,
    inventory: CaptureInventory,
}
impl CapturedSource {
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }
    pub fn blobs(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.blobs
    }
    pub fn inventory(&self) -> &CaptureInventory {
        &self.inventory
    }
    pub fn record(
        &self,
        run_id: RunId,
        id: RecordId,
        at: Timestamp,
    ) -> Result<StoredRecord<CapturePayload>, IdentityError> {
        let p = CapturePayload::new(
            self.manifest.digest()?,
            SourceKind::Unknown,
            SourceKindBasis::Unknown,
            vec![],
            self.inventory.clone(),
            None,
            SourceStability::Stable,
        )?;
        StoredRecord::new(RecordEnvelope::new(id, run_id, at, None, p)?)
    }
}
pub fn excluded(selector: &PathSelector, path: &str) -> bool {
    let mut prefix = String::new();
    for part in path.split('/') {
        if part == ".git" {
            return true;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if selector
            .exclude
            .iter()
            .any(|p| super::selector::matches(p, &prefix))
        {
            return true;
        }
    }
    false
}
pub fn included(selector: &PathSelector, path: &str) -> bool {
    !excluded(selector, path)
        && (selector.include.is_empty()
            || selector
                .include
                .iter()
                .any(|p| super::selector::matches(p, path)))
}

pub fn capture(
    source: &Path,
    selector: &PathSelector,
    limits: &CaptureLimits,
    mut guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<CapturedSource, IdentityError> {
    capture_observed(source, selector, limits, &mut guard, || {})
}
fn capture_observed(
    source: &Path,
    selector: &PathSelector,
    limits: &CaptureLimits,
    mut guard: impl FnMut() -> Result<(), IdentityError>,
    mut after_first_pass: impl FnMut(),
) -> Result<CapturedSource, IdentityError> {
    selector.validate()?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, limits, guard);
        Err(IdentityError::InvalidDocument(
            "source capture requires Linux openat2 capabilities",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        use super::filesystem::native::{Kind, SourceRoot};
        let root = SourceRoot::open(source)?;
        let first = root.scan(
            limits.max_entries,
            limits.max_depth,
            |p| excluded(selector, p),
            &mut guard,
        )?;
        let mut selected = BTreeSet::new();
        for (path, node) in &first {
            if included(selector, path.as_str()) {
                if !matches!(node.kind, Kind::File | Kind::Directory) {
                    return Err(IdentityError::InvalidDocument(
                        "selected source contains a symlink or special file",
                    ));
                }
                selected.insert(path.clone());
            }
        }
        let mut parents = vec![];
        for path in &selected {
            let mut p = path.as_str();
            while let Some((parent, _)) = p.rsplit_once('/') {
                parents.push(parent.parse()?);
                p = parent;
            }
        }
        selected.extend(parents);
        if selected.is_empty() {
            return Err(IdentityError::InvalidDocument(
                "source selector produces an empty scope",
            ));
        }
        let count = selected
            .iter()
            .filter(|p| first[*p].kind == Kind::File)
            .count() as u64;
        let total = selected
            .iter()
            .filter(|p| first[*p].kind == Kind::File)
            .try_fold(0u64, |n, p| {
                n.checked_add(first[p].size())
                    .ok_or(IdentityError::InvalidUInt)
            })?;
        if count > limits.max_files || total > limits.max_bytes {
            return Err(IdentityError::InvalidDocument(
                "captured source exceeds file or byte budget",
            ));
        }
        let mut entries = vec![];
        let mut blobs = BTreeMap::new();
        let mut file_hashes = BTreeMap::new();
        for path in &selected {
            let node = &first[path];
            match node.kind {
                Kind::Directory => entries.push(Entry::Directory { path: path.clone() }),
                Kind::File => {
                    let bytes = root.read(node, limits.max_bytes, &mut guard)?;
                    let hash = Digest::of_bytes(&bytes);
                    entries.push(Entry::from_bytes(path.clone(), &bytes, node.executable()));
                    blobs.insert(hash, bytes);
                    file_hashes.insert(path.clone(), hash);
                }
                _ => return Err(IdentityError::InvalidDocument("unsupported source parent")),
            }
        }
        after_first_pass();
        guard()?;
        let second = root.scan(
            limits.max_entries,
            limits.max_depth,
            |p| excluded(selector, p),
            &mut guard,
        )?;
        if first != second {
            return Err(IdentityError::InvalidDocument(
                "source inventory or metadata changed between capture passes",
            ));
        }
        for path in &selected {
            let node = &second[path];
            if node.kind == Kind::File {
                let bytes = root.read(node, limits.max_bytes, &mut guard)?;
                if Digest::of_bytes(&bytes) != file_hashes[path] {
                    return Err(IdentityError::InvalidDocument(
                        "source bytes changed between capture passes",
                    ));
                }
            }
        }
        root.check()?;
        guard()?;
        let inventory = CaptureInventory::new(
            first
                .keys()
                .map(|p| {
                    InventoryItem::new(
                        p.clone(),
                        if selected.contains(p) {
                            InventoryDisposition::Included
                        } else {
                            InventoryDisposition::Excluded
                        },
                        if selected.contains(p) {
                            None
                        } else {
                            Some(BuiltinReason::ScopeDenied.into())
                        },
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
        )?;
        let manifest = ArtifactManifest::new(entries)?;
        inventory.verify_manifest(&manifest)?;
        manifest.verify_blobs(|h| blobs.get(h))?;
        Ok(CapturedSource {
            manifest,
            blobs,
            inventory,
        })
    }
}
