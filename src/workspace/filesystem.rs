//! Linux descriptor-relative, no-follow source reads with bounded discovery.
//!
//! Every child is resolved beneath an already opened root. Links, mount escapes,
//! changed inode/metadata and blocking special-file reads never become source
//! bytes. Source files are opened read-only and copied, never linked or executed.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Capture metadata also serves contract tests.")
)]
#[cfg(target_os = "linux")]
pub(crate) mod native {
    use crate::domain::identity::{IdentityError, RelativePath};
    use rustix::fs::{self as sys, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Stat};
    use std::{
        collections::BTreeMap,
        fs::{File, Metadata},
        io::Read,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
    };
    fn invalid(s: &'static str) -> IdentityError {
        IdentityError::InvalidDocument(s)
    }
    fn call<T>(r: Result<T, rustix::io::Errno>) -> Result<T, IdentityError> {
        r.map_err(|_| invalid("no-follow source operation failed"))
    }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Stamp {
        dev: u64,
        ino: u64,
        mode: u32,
        links: u64,
        size: u64,
        mtime: i64,
        mtime_ns: i64,
        ctime: i64,
        ctime_ns: i64,
    }
    impl Stamp {
        fn stat(s: &Stat) -> Self {
            Self {
                dev: s.st_dev,
                ino: s.st_ino,
                mode: s.st_mode,
                links: s.st_nlink,
                size: s.st_size as u64,
                mtime: s.st_mtime,
                mtime_ns: s.st_mtime_nsec as i64,
                ctime: s.st_ctime,
                ctime_ns: s.st_ctime_nsec as i64,
            }
        }
        fn metadata(m: &Metadata) -> Self {
            Self {
                dev: m.dev(),
                ino: m.ino(),
                mode: m.mode(),
                links: m.nlink(),
                size: m.len(),
                mtime: m.mtime(),
                mtime_ns: m.mtime_nsec(),
                ctime: m.ctime(),
                ctime_ns: m.ctime_nsec(),
            }
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        File,
        Directory,
        Symlink,
        Other,
    }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Node {
        pub path: RelativePath,
        pub kind: Kind,
        pub stamp: Stamp,
        pub pruned: bool,
    }
    impl Node {
        pub fn size(&self) -> u64 {
            self.stamp.size
        }
        pub fn executable(&self) -> bool {
            self.stamp.mode & 0o111 != 0
        }
        pub fn singly_linked(&self) -> bool {
            self.stamp.links == 1
        }
    }
    pub struct SourceRoot {
        file: File,
        path: PathBuf,
        identity: (u64, u64),
    }
    impl SourceRoot {
        pub fn open(path: &Path) -> Result<Self, IdentityError> {
            let fd = call(sys::openat2(
                sys::CWD,
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            ))?;
            let file = File::from(fd);
            let m = file
                .metadata()
                .map_err(|_| invalid("cannot inspect source root"))?;
            let path = path
                .canonicalize()
                .map_err(|_| invalid("cannot resolve source root"))?;
            let root = Self {
                file,
                path,
                identity: (m.dev(), m.ino()),
            };
            root.check()?;
            Ok(root)
        }
        pub fn check(&self) -> Result<(), IdentityError> {
            let fd = call(sys::openat2(
                sys::CWD,
                &self.path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            ))?;
            let s = call(sys::fstat(fd))?;
            if (s.st_dev, s.st_ino) != self.identity {
                return Err(invalid("source root identity changed"));
            }
            Ok(())
        }
        fn open_child(&self, path: &str, flags: OFlags) -> Result<File, IdentityError> {
            let fd = call(sys::openat2(
                &self.file,
                path,
                flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            ))?;
            Ok(File::from(fd))
        }
        pub fn scan(
            &self,
            max_nodes: usize,
            max_depth: usize,
            prune: impl Fn(&str) -> bool,
            guard: &mut impl FnMut() -> Result<(), IdentityError>,
        ) -> Result<BTreeMap<RelativePath, Node>, IdentityError> {
            guard()?;
            self.check()?;
            let root_before = Stamp::metadata(
                &self
                    .file
                    .metadata()
                    .map_err(|_| invalid("cannot inspect capture root"))?,
            );
            let mut result = BTreeMap::new();
            let mut stack = vec![(String::new(), 0usize)];
            while let Some((prefix, depth)) = stack.pop() {
                guard()?;
                if depth > max_depth {
                    return Err(invalid("source discovery depth budget exceeded"));
                }
                let dir = self.open_child(
                    if prefix.is_empty() { "." } else { &prefix },
                    OFlags::RDONLY | OFlags::DIRECTORY,
                )?;
                let before = Stamp::metadata(
                    &dir.metadata()
                        .map_err(|_| invalid("cannot inspect source directory"))?,
                );
                let mut entries = call(Dir::read_from(&dir))?;
                while let Some(entry) = entries.read() {
                    guard()?;
                    let entry = call(entry)?;
                    let name = entry.file_name().to_bytes();
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let name = std::str::from_utf8(name).map_err(|_| IdentityError::InvalidPath)?;
                    let path = if prefix.is_empty() {
                        name.to_string()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    let relative: RelativePath = path.parse()?;
                    if result.len() >= max_nodes {
                        return Err(invalid("source discovery entry budget exceeded"));
                    }
                    let stat = call(sys::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW))?;
                    let kind = match FileType::from_raw_mode(stat.st_mode) {
                        FileType::RegularFile => Kind::File,
                        FileType::Directory => Kind::Directory,
                        FileType::Symlink => Kind::Symlink,
                        _ => Kind::Other,
                    };
                    let pruned = prune(&path);
                    let node = Node {
                        path: relative.clone(),
                        kind,
                        stamp: Stamp::stat(&stat),
                        pruned,
                    };
                    if result.insert(relative, node).is_some() {
                        return Err(invalid("source directory repeated a path"));
                    }
                    if kind == Kind::Directory && !pruned {
                        stack.push((path, depth + 1));
                    }
                }
                let after = Stamp::metadata(
                    &dir.metadata()
                        .map_err(|_| invalid("cannot recheck source directory"))?,
                );
                if before != after {
                    return Err(invalid("source directory changed during discovery"));
                }
            }
            if root_before
                != Stamp::metadata(
                    &self
                        .file
                        .metadata()
                        .map_err(|_| invalid("cannot recheck source root"))?,
                )
            {
                return Err(invalid("source root changed during discovery"));
            }
            self.check()?;
            Ok(result)
        }
        pub fn read(
            &self,
            node: &Node,
            limit: u64,
            guard: &mut impl FnMut() -> Result<(), IdentityError>,
        ) -> Result<Vec<u8>, IdentityError> {
            guard()?;
            if node.kind != Kind::File || !node.singly_linked() {
                return Err(invalid(
                    "selected source entry is linked or not a regular file",
                ));
            }
            let mut file =
                self.open_child(node.path.as_str(), OFlags::RDONLY | OFlags::NONBLOCK)?;
            let before = file
                .metadata()
                .map_err(|_| invalid("cannot inspect opened source file"))?;
            if !before.is_file() || Stamp::metadata(&before) != node.stamp {
                return Err(invalid("source file changed before read"));
            }
            if before.len() > limit {
                return Err(invalid("source byte budget exceeded"));
            }
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                guard()?;
                let n = file
                    .read(&mut chunk)
                    .map_err(|_| invalid("source file read failed"))?;
                if n == 0 {
                    break;
                }
                if bytes.len() as u64 + n as u64 > limit {
                    return Err(invalid("source grew beyond its byte budget"));
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            let after = file
                .metadata()
                .map_err(|_| invalid("cannot recheck opened source file"))?;
            if Stamp::metadata(&before) != Stamp::metadata(&after)
                || bytes.len() as u64 != before.len()
            {
                return Err(invalid("source file changed during read"));
            }
            Ok(bytes)
        }
    }
}
