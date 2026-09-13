use crate::diagnostic::{PackageError, Result};
use crate::request_path::RequestPath;
use rustix::fd::OwnedFd;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;

const RESOLVE_POLICY: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

#[derive(Debug)]
pub struct Workspace {
    root: OwnedFd,
}

#[derive(Debug)]
pub struct OpenedSource {
    pub file: File,
    pub identity: SourceIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceIdentity {
    pub device: u64,
    pub inode: u64,
    pub bytes: u64,
    pub hard_links: u64,
}

#[derive(Debug)]
pub(crate) struct OpenedParent {
    pub fd: OwnedFd,
    pub leaf: String,
    pub identity: DirectoryIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryIdentity {
    pub device: u64,
    pub inode: u64,
}

impl Workspace {
    /// `root` is a trusted host setting; request input must never be able
    /// to change `root` through this entry point.
    pub fn open(root: &Path) -> Result<Self> {
        let fd = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| PackageError::code("WORKSPACE_OPEN_FAILED"))?;
        let stat = fstat(&fd).map_err(|_| PackageError::code("WORKSPACE_STAT_FAILED"))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(PackageError::code("WORKSPACE_NOT_DIRECTORY"));
        }
        Ok(Self { root: fd })
    }

    pub fn open_source(&self, path: &RequestPath) -> Result<OpenedSource> {
        let fd = openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            RESOLVE_POLICY,
        )
        .map_err(|_| PackageError::code("SOURCE_OPEN_FAILED"))?;
        let stat = fstat(&fd).map_err(|_| PackageError::code("SOURCE_STAT_FAILED"))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(PackageError::code("SOURCE_NOT_REGULAR_FILE"));
        }
        if stat.st_nlink != 1 {
            return Err(PackageError::code("SOURCE_HARD_LINK_UNSUPPORTED"));
        }
        let bytes =
            u64::try_from(stat.st_size).map_err(|_| PackageError::code("SOURCE_SIZE_INVALID"))?;
        Ok(OpenedSource {
            file: File::from(fd),
            identity: SourceIdentity {
                device: stat.st_dev,
                inode: stat.st_ino,
                bytes,
                hard_links: u64::from(stat.st_nlink),
            },
        })
    }

    pub(crate) fn open_parent(&self, path: &RequestPath) -> Result<OpenedParent> {
        let (parent, leaf) = path.parent_and_leaf();
        let fd = openat2(
            &self.root,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_POLICY,
        )
        .map_err(|_| PackageError::code("OUTPUT_PARENT_OPEN_FAILED"))?;
        let stat = fstat(&fd).map_err(|_| PackageError::code("OUTPUT_PARENT_STAT_FAILED"))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(PackageError::code("OUTPUT_PARENT_NOT_DIRECTORY"));
        }
        Ok(OpenedParent {
            fd,
            leaf: leaf.to_owned(),
            identity: DirectoryIdentity {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-workspace-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn opens_regular_source_via_descriptor_relative_lookup() {
        let root = test_dir();
        fs::write(root.join("sample.odt"), b"zip").unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let opened = workspace
            .open_source(&RequestPath::parse("sample.odt").unwrap())
            .unwrap();
        assert_eq!(opened.identity.bytes, 3);
        drop(opened);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn openat2_rejects_symlink_source_and_intermediate_directory() {
        let root = test_dir();
        fs::create_dir(root.join("real")).unwrap();
        fs::write(root.join("real/sample.odt"), b"zip").unwrap();
        symlink("real/sample.odt", root.join("link.odt")).unwrap();
        symlink("real", root.join("linked-dir")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        for path in ["link.odt", "linked-dir/sample.odt"] {
            assert_eq!(
                workspace
                    .open_source(&RequestPath::parse(path).unwrap())
                    .unwrap_err()
                    .to_string(),
                "SOURCE_OPEN_FAILED"
            );
        }
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_hard_linked_source() {
        let root = test_dir();
        fs::write(root.join("sample.odt"), b"zip").unwrap();
        fs::hard_link(root.join("sample.odt"), root.join("other.odt")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        assert_eq!(
            workspace
                .open_source(&RequestPath::parse("sample.odt").unwrap())
                .unwrap_err()
                .to_string(),
            "SOURCE_HARD_LINK_UNSUPPORTED"
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_non_regular_source() {
        let root = test_dir();
        fs::create_dir(root.join("directory.odt")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        assert_eq!(
            workspace
                .open_source(&RequestPath::parse("directory.odt").unwrap())
                .unwrap_err()
                .to_string(),
            "SOURCE_NOT_REGULAR_FILE"
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }
}
