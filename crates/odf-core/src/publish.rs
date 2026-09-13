use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::workspace::OpenedParent;
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, fsync, openat, renameat_with, unlinkat};
use rustix::io::Errno;
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_STAGING_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) fn ensure_output_absent(parent: &OpenedParent) -> Result<()> {
    match openat(
        &parent.fd,
        parent.leaf.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(_) => Err(PackageError::code("OUTPUT_EXISTS")),
        Err(error) if error == Errno::NOENT => Ok(()),
        Err(_) => Err(PackageError::code("OUTPUT_EXISTENCE_CHECK_FAILED")),
    }
}

pub(crate) fn create_staging(parent: &OpenedParent) -> Result<(File, StagingGuard<'_>)> {
    for _ in 0..128 {
        let id = NEXT_STAGING_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!(".odf-rs-stage-{}-{id}", std::process::id());
        match openat(
            &parent.fd,
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => {
                let guard = StagingGuard {
                    parent: &parent.fd,
                    name,
                    active: true,
                };
                return Ok((File::from(fd), guard));
            }
            Err(error) if error == Errno::EXIST => continue,
            Err(_) => return Err(PackageError::code("STAGING_CREATE_FAILED")),
        }
    }
    Err(PackageError::code("STAGING_NAME_EXHAUSTED"))
}

pub(crate) fn publish_staging(
    parent: &OpenedParent,
    staging: &mut StagingGuard<'_>,
) -> Result<Vec<Diagnostic>> {
    match renameat_with(
        &parent.fd,
        staging.name.as_str(),
        &parent.fd,
        parent.leaf.as_str(),
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {}
        Err(error) if error == Errno::EXIST => return Err(PackageError::code("OUTPUT_RACE")),
        Err(error) if matches!(error, Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
            return Err(PackageError::code("ATOMIC_PUBLISH_UNAVAILABLE"));
        }
        Err(_) => return Err(PackageError::code("ATOMIC_PUBLISH_FAILED")),
    }
    staging.disarm();

    let mut warnings = Vec::new();
    if fsync(&parent.fd).is_err() {
        warnings.push(Diagnostic::error("OUTPUT_DIRECTORY_FSYNC_FAILED"));
    }
    Ok(warnings)
}

pub(crate) struct StagingGuard<'a> {
    parent: &'a OwnedFd,
    pub(crate) name: String,
    active: bool,
}

impl StagingGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }

    pub(crate) fn cleanup(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        unlinkat(self.parent, self.name.as_str(), AtFlags::empty())
            .map_err(|_| PackageError::code("STAGING_CLEANUP_FAILED"))?;
        self.active = false;
        Ok(())
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = unlinkat(self.parent, self.name.as_str(), AtFlags::empty());
        }
    }
}
