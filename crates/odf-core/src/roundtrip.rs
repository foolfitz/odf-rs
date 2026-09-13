use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::inspect::{InspectReport, inspect_package};
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::publish::{create_staging, ensure_output_absent, publish_staging};
use crate::request_path::RequestPath;
use crate::workspace::{OpenedParent, Workspace};
#[cfg(not(test))]
use rustix::fs::{Mode, OFlags, openat};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoundTripReport {
    pub verdict: String,
    pub published: bool,
    pub source_path: String,
    pub output_path: String,
    pub source_unchanged: bool,
    pub manifest_xml_serialize_count: u64,
    pub source: InspectReport,
    pub output: InspectReport,
    pub preservation: PreservationSummary,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreservationSummary {
    pub content_matched_entries: u64,
    pub raw_payload_matched_entries: u64,
    pub container_matched_entries: u64,
    pub manifest_equal: bool,
    pub classified_differences: Vec<ContainerDifference>,
    pub unclassified_diff_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerDifference {
    pub code: String,
    pub classification: String,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    StagingCreate,
    Write,
    NoSpace,
    PostValidation,
    PublishRace,
    AtomicUnavailable,
    CancelBeforeWrite,
    CancelDuringCopy,
    CancelBeforePublish,
    DeadlineBeforeInspect,
    DeadlineDuringCopy,
    DeadlineBeforePublish,
}

pub fn round_trip_package(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<RoundTripReport> {
    round_trip_inner(
        workspace,
        source_path,
        output_path,
        limits,
        control,
        FaultSelector::None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultSelector {
    None,
    #[cfg(test)]
    Selected(Fault),
}

impl FaultSelector {
    fn is(self, _fault: FaultPoint) -> bool {
        match self {
            Self::None => false,
            #[cfg(test)]
            Self::Selected(selected) => selected == _fault.as_fault(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum FaultPoint {
    StagingCreate,
    Write,
    NoSpace,
    PostValidation,
    PublishRace,
    AtomicUnavailable,
    CancelBeforeWrite,
    CancelDuringCopy,
    CancelBeforePublish,
    DeadlineBeforeInspect,
    DeadlineDuringCopy,
    DeadlineBeforePublish,
}

#[cfg(test)]
impl FaultPoint {
    fn as_fault(self) -> Fault {
        match self {
            Self::StagingCreate => Fault::StagingCreate,
            Self::Write => Fault::Write,
            Self::NoSpace => Fault::NoSpace,
            Self::PostValidation => Fault::PostValidation,
            Self::PublishRace => Fault::PublishRace,
            Self::AtomicUnavailable => Fault::AtomicUnavailable,
            Self::CancelBeforeWrite => Fault::CancelBeforeWrite,
            Self::CancelDuringCopy => Fault::CancelDuringCopy,
            Self::CancelBeforePublish => Fault::CancelBeforePublish,
            Self::DeadlineBeforeInspect => Fault::DeadlineBeforeInspect,
            Self::DeadlineDuringCopy => Fault::DeadlineDuringCopy,
            Self::DeadlineBeforePublish => Fault::DeadlineBeforePublish,
        }
    }
}

fn round_trip_inner(
    workspace: &Workspace,
    source_path: &RequestPath,
    output_path: &RequestPath,
    limits: &ResourceLimits,
    control: &ExecutionControl,
    fault: FaultSelector,
) -> Result<RoundTripReport> {
    if source_path == output_path {
        return Err(PackageError::code("PATH_SOURCE_EQUALS_OUTPUT"));
    }
    if fault.is(FaultPoint::DeadlineBeforeInspect) {
        return Err(PackageError::code("DEADLINE_EXCEEDED"));
    }
    control.check()?;

    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    if before.source_bytes != original_identity.bytes {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_INSPECTION"));
    }

    let parent = workspace.open_parent(output_path)?;
    ensure_output_absent(&parent)?;
    if fault.is(FaultPoint::StagingCreate) {
        return Err(PackageError::code("STAGING_CREATE_FAILED"));
    }
    let (mut staging_file, mut staging) = create_staging(&parent)?;

    let staged_result = (|| {
        if fault.is(FaultPoint::CancelBeforeWrite) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::Write) {
            return Err(PackageError::code("WRITE_FAILED"));
        }
        if fault.is(FaultPoint::NoSpace) {
            return Err(PackageError::code("WRITE_NO_SPACE"));
        }
        raw_copy_archive(&source.file, &mut staging_file, control, fault)?;
        staging_file
            .sync_all()
            .map_err(|_| PackageError::code("STAGING_SYNC_FAILED"))?;

        if fault.is(FaultPoint::PostValidation) {
            return Err(PackageError::code("POSTVALIDATE_FAILED"));
        }
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("STAGING_SEEK_FAILED"))?;
        let after = inspect_package(&mut staging_file, limits, control)?;
        let preservation = compare_preservation(&before, &after)?;

        // Both the original descriptor and the request path are
        // re-verified; publishing is refused if either has changed.
        let original_again = inspect_package(&mut source.file, limits, control)?;
        if original_again.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }
        let mut reopened = workspace.open_source(source_path)?;
        if reopened.identity != original_identity {
            return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_BEFORE_PUBLISH"));
        }
        let reopened_report = inspect_package(&mut reopened.file, limits, control)?;
        if reopened_report.source_sha256 != before.source_sha256 {
            return Err(PackageError::code("SOURCE_CHANGED_BEFORE_PUBLISH"));
        }

        let parent_again = workspace.open_parent(output_path)?;
        if parent_again.identity != parent.identity {
            return Err(PackageError::code("OUTPUT_PARENT_CHANGED_BEFORE_PUBLISH"));
        }
        ensure_output_absent(&parent)?;

        if fault.is(FaultPoint::CancelBeforePublish) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::DeadlineBeforePublish) {
            return Err(PackageError::code("DEADLINE_EXCEEDED"));
        }

        if fault.is(FaultPoint::PublishRace) {
            create_competing_output(&parent)?;
        }
        if fault.is(FaultPoint::AtomicUnavailable) {
            return Err(PackageError::code("ATOMIC_PUBLISH_UNAVAILABLE"));
        }

        let warnings = publish_staging(&parent, &mut staging)?;
        Ok(RoundTripReport {
            verdict: "PASS".to_owned(),
            published: true,
            source_path: source_path.as_str().to_owned(),
            output_path: output_path.as_str().to_owned(),
            source_unchanged: true,
            manifest_xml_serialize_count: 0,
            source: before,
            output: after,
            preservation,
            warnings,
        })
    })();

    match staged_result {
        Ok(report) => Ok(report),
        Err(error) => match staging.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(cleanup),
        },
    }
}

fn raw_copy_archive(
    source: &File,
    staging: &mut File,
    control: &ExecutionControl,
    fault: FaultSelector,
) -> Result<()> {
    let mut source = source
        .try_clone()
        .map_err(|_| PackageError::code("SOURCE_CLONE_FAILED"))?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_SEEK_FAILED"))?;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        control.check()?;
        let count = source
            .read(&mut buffer)
            .map_err(|_| PackageError::code("SOURCE_READ_FAILED"))?;
        if count == 0 {
            break;
        }
        staging
            .write_all(&buffer[..count])
            .map_err(|_| PackageError::code("WRITE_FAILED"))?;
        if fault.is(FaultPoint::CancelDuringCopy) {
            return Err(PackageError::code("CANCELLED"));
        }
        if fault.is(FaultPoint::DeadlineDuringCopy) {
            return Err(PackageError::code("DEADLINE_EXCEEDED"));
        }
    }
    Ok(())
}

fn compare_preservation(
    before: &InspectReport,
    after: &InspectReport,
) -> Result<PreservationSummary> {
    if before.entries.len() != after.entries.len() {
        return Err(PackageError::code("PRESERVE_ENTRY_COUNT_MISMATCH"));
    }
    if before.package_media_type != after.package_media_type || before.manifest != after.manifest {
        return Err(PackageError::code("PRESERVE_MANIFEST_MISMATCH"));
    }
    for (left, right) in before.entries.iter().zip(&after.entries) {
        if left.order != right.order
            || left.name != right.name
            || left.kind != right.kind
            || left.compression_method != right.compression_method
            || left.crc32 != right.crc32
            || left.uncompressed_bytes != right.uncompressed_bytes
            || left.actual_uncompressed_bytes != right.actual_uncompressed_bytes
            || left.content_sha256 != right.content_sha256
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_CONTENT_MISMATCH").part(&left.name),
            ));
        }
        if left.raw_payload_sha256 != right.raw_payload_sha256
            || left.compressed_bytes != right.compressed_bytes
        {
            return Err(PackageError::new(
                Diagnostic::error("PRESERVE_RAW_PAYLOAD_MISMATCH").part(&left.name),
            ));
        }
    }
    if before.raw.entries != after.raw.entries
        || before.raw.central_directory_offset != after.raw.central_directory_offset
        || before.raw.central_directory_bytes != after.raw.central_directory_bytes
        || before.raw.central_directory_sha256 != after.raw.central_directory_sha256
        || before.raw.archive_comment_bytes != after.raw.archive_comment_bytes
        || before.raw.archive_comment_sha256 != after.raw.archive_comment_sha256
    {
        return Err(PackageError::code("PRESERVE_CONTAINER_UNCLASSIFIED_DIFF"));
    }

    let mut classified_differences = Vec::new();
    if before.source_sha256 != after.source_sha256 {
        classified_differences.push(ContainerDifference {
            code: "WHOLE_ARCHIVE_HASH_DIFF".to_owned(),
            classification: "CONTAINER_FRAMING_ONLY".to_owned(),
        });
    }
    if before.source_bytes != after.source_bytes {
        classified_differences.push(ContainerDifference {
            code: "WHOLE_ARCHIVE_SIZE_DIFF".to_owned(),
            classification: "CONTAINER_FRAMING_ONLY".to_owned(),
        });
    }
    Ok(PreservationSummary {
        content_matched_entries: before.entries.len() as u64,
        raw_payload_matched_entries: before.entries.len() as u64,
        container_matched_entries: before.entries.len() as u64,
        manifest_equal: true,
        classified_differences,
        unclassified_diff_count: 0,
    })
}

#[cfg(not(test))]
fn create_competing_output(parent: &OpenedParent) -> Result<()> {
    openat(
        &parent.fd,
        parent.leaf.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map(drop)
    .map_err(|_| PackageError::code("FAULT_INJECTION_SETUP_FAILED"))
}

#[cfg(test)]
fn create_competing_output(parent: &OpenedParent) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::process::Command;

    // Creates the competing file from an independent process, via the
    // directory descriptor the parent process still has open; this
    // still exercises the real renameat2(RENAME_NOREPLACE) kernel
    // semantics, rather than faking a process race with a thread.
    let target = format!(
        "/proc/{}/fd/{}/{}",
        std::process::id(),
        parent.fd.as_raw_fd(),
        parent.leaf
    );
    let status = Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(fd)",
            target.as_str(),
        ])
        .status()
        .map_err(|_| PackageError::code("TEST_RACE_PROCESS_FAILED"))?;
    if !status.success() {
        return Err(PackageError::code("TEST_RACE_PROCESS_FAILED"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Cursor, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "odf-rs-roundtrip-test-{}-{}",
            std::process::id(),
            NEXT_TEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn package() -> Vec<u8> {
        let mime = "application/vnd.oasis.opendocument.text";
        let manifest = format!(
            r#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="/" m:media-type="{mime}"/><m:file-entry m:full-path="content.xml" m:media-type="text/xml"/></m:manifest>"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(mime.as_bytes()).unwrap();
            writer
                .start_file("content.xml", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"<not-parsed/>").unwrap();
            writer
                .start_file("META-INF/manifest.xml", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(manifest.as_bytes()).unwrap();
            writer.set_raw_comment(Box::from(&b"phase1"[..])).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn setup() -> (PathBuf, Vec<u8>) {
        let root = test_dir();
        let bytes = package();
        fs::write(root.join("source.odt"), &bytes).unwrap();
        (root, bytes)
    }

    fn staging_names(root: &Path) -> Vec<String> {
        fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".odf-rs-stage-"))
            .collect()
    }

    #[test]
    fn raw_roundtrip_publishes_safely_and_leaves_source_unchanged() {
        let (root, source_bytes) = setup();
        let workspace = Workspace::open(&root).unwrap();
        let report = round_trip_package(
            &workspace,
            &RequestPath::parse("source.odt").unwrap(),
            &RequestPath::parse("output.odt").unwrap(),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(report.published);
        assert!(report.source_unchanged);
        assert_eq!(report.preservation.unclassified_diff_count, 0);
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        assert_eq!(fs::read(root.join("output.odt")).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn never_overwrites_existing_output() {
        let (root, source_bytes) = setup();
        fs::write(root.join("output.odt"), b"existing").unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let error = round_trip_package(
            &workspace,
            &RequestPath::parse("source.odt").unwrap(),
            &RequestPath::parse("output.odt").unwrap(),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_EXISTS");
        assert_eq!(fs::read(root.join("output.odt")).unwrap(), b"existing");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_source_equal_to_output_before_any_write() {
        let (root, source_bytes) = setup();
        let workspace = Workspace::open(&root).unwrap();
        let path = RequestPath::parse("source.odt").unwrap();
        let error = round_trip_package(
            &workspace,
            &path,
            &path,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "PATH_SOURCE_EQUALS_OUTPUT");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn output_parent_symlink_is_rejected_by_openat2() {
        use std::os::unix::fs::symlink;

        let (root, source_bytes) = setup();
        fs::create_dir(root.join("real-output")).unwrap();
        symlink("real-output", root.join("linked-output")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let error = round_trip_package(
            &workspace,
            &RequestPath::parse("source.odt").unwrap(),
            &RequestPath::parse("linked-output/output.odt").unwrap(),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_PARENT_OPEN_FAILED");
        assert!(!root.join("real-output/output.odt").exists());
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fault_matrix_cleans_up_staging_and_leaves_source_unchanged() {
        for (fault, expected) in [
            (Fault::StagingCreate, "STAGING_CREATE_FAILED"),
            (Fault::Write, "WRITE_FAILED"),
            (Fault::NoSpace, "WRITE_NO_SPACE"),
            (Fault::PostValidation, "POSTVALIDATE_FAILED"),
            (Fault::AtomicUnavailable, "ATOMIC_PUBLISH_UNAVAILABLE"),
            (Fault::CancelBeforeWrite, "CANCELLED"),
            (Fault::CancelDuringCopy, "CANCELLED"),
            (Fault::CancelBeforePublish, "CANCELLED"),
            (Fault::DeadlineBeforeInspect, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineDuringCopy, "DEADLINE_EXCEEDED"),
            (Fault::DeadlineBeforePublish, "DEADLINE_EXCEEDED"),
        ] {
            let (root, source_bytes) = setup();
            let workspace = Workspace::open(&root).unwrap();
            let result = round_trip_inner(
                &workspace,
                &RequestPath::parse("source.odt").unwrap(),
                &RequestPath::parse("output.odt").unwrap(),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
                FaultSelector::Selected(fault),
            );
            assert_eq!(result.unwrap_err().to_string(), expected, "{fault:?}");
            assert!(!root.join("output.odt").exists(), "{fault:?}");
            assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
            assert!(staging_names(&root).is_empty(), "{fault:?}");
            drop(workspace);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn independent_process_race_keeps_competitor_without_overwriting() {
        let (root, source_bytes) = setup();
        let workspace = Workspace::open(&root).unwrap();
        let error = round_trip_inner(
            &workspace,
            &RequestPath::parse("source.odt").unwrap(),
            &RequestPath::parse("output.odt").unwrap(),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
            FaultSelector::Selected(Fault::PublishRace),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "OUTPUT_RACE");
        assert_eq!(fs::read(root.join("output.odt")).unwrap(), b"");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn os_permission_denial_fails_staging_create() {
        use std::os::unix::fs::PermissionsExt;

        let (root, source_bytes) = setup();
        let workspace = Workspace::open(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        let result = round_trip_package(
            &workspace,
            &RequestPath::parse("source.odt").unwrap(),
            &RequestPath::parse("output.odt").unwrap(),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "STAGING_CREATE_FAILED");
        assert_eq!(fs::read(root.join("source.odt")).unwrap(), source_bytes);
        assert!(!root.join("output.odt").exists());
        assert!(staging_names(&root).is_empty());
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }
}
