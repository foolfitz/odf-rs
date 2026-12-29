//! What [`read_raw_zip_for_validation`] reads and [`read_raw_zip`] refuses.
//!
//! Every test starts from a form a real writer produces and changes one
//! thing at a time: each change must bring back a refusal.

use super::*;
use std::io::Cursor;

const DATA: &[u8] = b"<a/>";
const SIZE: u32 = 4;
const CRC: u32 = 0x01d1_1cd4;
const FULL: u32 = u32::MAX;
const MAX_ENTRIES: u64 = 10;

/// One stored entry and what its headers say about it.
#[derive(Clone)]
struct Member {
    central_flags: u16,
    local_flags: u16,
    central_version: u16,
    local_version: u16,
    local_method: u16,
    local_time: u16,
    /// CRC-32, compressed size, uncompressed size.
    local: [u32; 3],
    /// Compressed size, uncompressed size, local header offset.
    central: [u32; 3],
    disk: u16,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    descriptor: Vec<u8>,
}

/// The classic end record's fields, in order, and the ZIP64 records.
#[derive(Clone)]
struct End {
    disks: [u16; 2],
    entries: [u16; 2],
    /// `None` is the real value.
    central: [Option<u32>; 2],
    zip64: Option<Zip64End>,
}

#[derive(Clone)]
struct Zip64End {
    signature: u32,
    record_bytes: u64,
    disks: [u32; 2],
    entries: [u64; 2],
    /// Added to the real size and offset of the central directory.
    central_shift: [u64; 2],
    locator_disk: u32,
    /// Added to the real offset of the record.
    locator_shift: u64,
    locator_disks: u32,
    /// Between the record and the locator.
    gap: usize,
}

const ZIP64_END: Zip64End = Zip64End {
    signature: ZIP64_EOCD_SIGNATURE,
    record_bytes: 44,
    disks: [0, 0],
    entries: [1, 1],
    central_shift: [0, 0],
    locator_disk: 0,
    locator_shift: 0,
    locator_disks: 1,
    gap: 0,
};

const CLASSIC_END: End = End {
    disks: [0, 0],
    entries: [1, 1],
    central: [None, None],
    zip64: None,
};

fn plain() -> Member {
    Member {
        central_flags: 0,
        local_flags: 0,
        central_version: 20,
        local_version: 20,
        local_method: 0,
        local_time: 0,
        local: [CRC, SIZE, SIZE],
        central: [SIZE, SIZE, 0],
        disk: 0,
        local_extra: Vec::new(),
        central_extra: Vec::new(),
        descriptor: Vec::new(),
    }
}

fn zip64_field(values: &[u64]) -> Vec<u8> {
    let mut field = vec![1, 0, (values.len() * 8) as u8, 0];
    values
        .iter()
        .for_each(|value| field.extend(value.to_le_bytes()));
    field
}

fn descriptor(signature: Option<u32>, crc: u32, sizes: [u64; 2], wide: bool) -> Vec<u8> {
    let mut out = Vec::new();
    signature
        .iter()
        .for_each(|value| out.extend(value.to_le_bytes()));
    out.extend(crc.to_le_bytes());
    for size in sizes {
        out.extend(&size.to_le_bytes()[..if wide { 8 } else { 4 }]);
    }
    out
}

const SIGNED: Option<u32> = Some(DATA_DESCRIPTOR_SIGNATURE);
const SIZES: [u64; 2] = [SIZE as u64, SIZE as u64];

fn archive(member: &Member, end: &End) -> Vec<u8> {
    let mut out = Vec::new();
    let put = |out: &mut Vec<u8>, values: &[u16]| {
        values
            .iter()
            .for_each(|value| out.extend(value.to_le_bytes()));
    };
    let put32 = |out: &mut Vec<u8>, values: &[u32]| {
        values
            .iter()
            .for_each(|value| out.extend(value.to_le_bytes()));
    };
    put32(&mut out, &[LOCAL_SIGNATURE]);
    put(
        &mut out,
        &[
            member.local_version,
            member.local_flags,
            member.local_method,
            member.local_time,
            0x21,
        ],
    );
    put32(&mut out, &member.local);
    put(&mut out, &[1, member.local_extra.len() as u16]);
    out.push(b'x');
    out.extend(&member.local_extra);
    out.extend(DATA);
    out.extend(&member.descriptor);

    let central_offset = out.len() as u64;
    put32(&mut out, &[CENTRAL_SIGNATURE]);
    put(
        &mut out,
        &[45, member.central_version, member.central_flags, 0, 0, 0x21],
    );
    put32(&mut out, &[CRC, member.central[0], member.central[1]]);
    put(
        &mut out,
        &[1, member.central_extra.len() as u16, 0, member.disk, 0],
    );
    put32(&mut out, &[0, member.central[2]]);
    out.push(b'x');
    out.extend(&member.central_extra);
    let central_size = out.len() as u64 - central_offset;

    if let Some(zip64) = &end.zip64 {
        let record = out.len() as u64;
        put32(&mut out, &[zip64.signature]);
        out.extend(zip64.record_bytes.to_le_bytes());
        put(&mut out, &[45, 45]);
        put32(&mut out, &zip64.disks);
        for value in [
            zip64.entries[0],
            zip64.entries[1],
            central_size.wrapping_add(zip64.central_shift[0]),
            central_offset.wrapping_add(zip64.central_shift[1]),
        ] {
            out.extend(value.to_le_bytes());
        }
        out.extend(vec![0; zip64.gap]);
        put32(&mut out, &[ZIP64_LOCATOR_SIGNATURE, zip64.locator_disk]);
        out.extend(record.wrapping_add(zip64.locator_shift).to_le_bytes());
        put32(&mut out, &[zip64.locator_disks]);
    }
    put32(&mut out, &[EOCD_SIGNATURE]);
    put(&mut out, &end.disks);
    put(&mut out, &end.entries);
    put32(
        &mut out,
        &[
            end.central[0].unwrap_or(central_size as u32),
            end.central[1].unwrap_or(central_offset as u32),
        ],
    );
    put(&mut out, &[0]);
    out
}

fn read(bytes: &[u8]) -> std::result::Result<ValidationZip, String> {
    read_raw_zip_for_validation(
        &mut Cursor::new(bytes),
        &ExecutionControl::default(),
        MAX_ENTRIES,
    )
    .map_err(|error| error.to_string())
}

/// `bytes` is read for validation, with the entry's real sizes and place, and
/// refused with `exact` for any other use. Returns `without_descriptor`.
#[track_caller]
fn accepted(bytes: &[u8], exact: &str) -> Vec<usize> {
    let archive = read(bytes).unwrap();
    let entry = &archive.report.entries[0];
    assert_eq!(archive.report.entry_count, 1);
    assert_eq!(
        (
            entry.compressed_bytes,
            entry.uncompressed_bytes,
            entry.local_header_offset,
            entry.crc32
        ),
        (u64::from(SIZE), u64::from(SIZE), 0, CRC)
    );
    let start = entry.data_start as usize;
    assert_eq!(&bytes[start..start + DATA.len()], DATA);
    let refused = read_raw_zip(&mut Cursor::new(bytes)).unwrap_err();
    assert_eq!(refused.to_string(), exact);
    archive.without_descriptor
}

#[track_caller]
fn refused(bytes: &[u8], code: &str) {
    assert_eq!(read(bytes).unwrap_err(), code);
    assert!(read_raw_zip(&mut Cursor::new(bytes)).is_err());
}

/// The expected code, and what to change.
type Change<T> = (&'static str, fn(&mut T));

/// Each change to `base` is refused with its code.
#[track_caller]
fn each_change_is_refused<T: Clone>(
    base: &T,
    write: impl Fn(&T) -> Vec<u8>,
    changes: &[Change<T>],
) {
    for (index, (code, change)) in changes.iter().enumerate() {
        let mut changed = base.clone();
        change(&mut changed);
        assert_eq!(read(&write(&changed)).unwrap_err(), *code, "change {index}");
    }
}

#[test]
fn a_plain_archive_reads_the_same_either_way() {
    let bytes = archive(&plain(), &CLASSIC_END);
    let archive = read(&bytes).unwrap();
    assert_eq!(archive.without_descriptor, Vec::<usize>::new());
    assert_eq!(
        archive.report,
        read_raw_zip(&mut Cursor::new(bytes)).unwrap()
    );
}

#[test]
fn zip64_end_records_are_read_when_they_agree() {
    // node archiver with forceZip64: every classic field but the disks.
    let forced = End {
        entries: [u16::MAX; 2],
        central: [Some(FULL); 2],
        zip64: Some(ZIP64_END),
        ..CLASSIC_END
    };
    assert!(accepted(&archive(&plain(), &forced), "ZIP64_UNSUPPORTED").is_empty());
    // As in a LibreOffice test document: the disks too.
    let all = End {
        disks: [u16::MAX; 2],
        ..forced.clone()
    };
    accepted(&archive(&plain(), &all), "ZIP_MULTI_DISK_UNSUPPORTED");
    // Every classic field repeats its value.
    let repeated = End {
        zip64: Some(ZIP64_END),
        ..CLASSIC_END
    };
    accepted(
        &archive(&plain(), &repeated),
        "ZIP_CENTRAL_DIRECTORY_BOUNDARY",
    );

    const INVALID: &str = "ZIP64_RECORD_INVALID";
    fn zip64(end: &mut End) -> &mut Zip64End {
        end.zip64.as_mut().unwrap()
    }
    each_change_is_refused(
        &repeated,
        |end| archive(&plain(), end),
        &[
            (INVALID, |end| end.disks[0] = 1),
            (INVALID, |end| end.disks[1] = 1),
            (INVALID, |end| end.entries[0] = 2),
            (INVALID, |end| end.entries[1] = 2),
            (INVALID, |end| end.central[0] = Some(46)),
            (INVALID, |end| end.central[1] = Some(1)),
            (INVALID, |end| zip64(end).signature ^= 1),
            (INVALID, |end| zip64(end).record_bytes = 45),
            (INVALID, |end| zip64(end).disks[0] = 1),
            (INVALID, |end| zip64(end).disks[1] = 1),
            (INVALID, |end| zip64(end).locator_disk = 1),
            (INVALID, |end| zip64(end).locator_disks = 0),
            (INVALID, |end| zip64(end).locator_disks = 2),
            (INVALID, |end| zip64(end).locator_shift = 1),
            (INVALID, |end| {
                zip64(end).locator_shift = 1_u64.wrapping_neg()
            }),
            (INVALID, |end| zip64(end).gap = 1),
        ],
    );
    each_change_is_refused(
        &all,
        |end| archive(&plain(), end),
        &[
            // Without the locator nothing gives the values.
            ("ZIP_MULTI_DISK_UNSUPPORTED", |end| end.zip64 = None),
            (INVALID, |end| zip64(end).entries = [2, 1]),
            (INVALID, |end| zip64(end).entries = [1, 2]),
            ("ZIP_CENTRAL_HEADER_INVALID", |end| {
                zip64(end).entries = [2, 2];
            }),
            ("LIMIT_ENTRY_COUNT_EXCEEDED", |end| {
                zip64(end).entries = [MAX_ENTRIES + 1; 2];
            }),
            ("LIMIT_ENTRY_COUNT_EXCEEDED", |end| {
                zip64(end).entries = [u64::MAX; 2];
            }),
            ("ZIP_CENTRAL_DIRECTORY_BOUNDARY", |end| {
                zip64(end).central_shift = [1, 0];
            }),
            ("ZIP_CENTRAL_DIRECTORY_BOUNDARY", |end| {
                zip64(end).central_shift = [0, 1];
            }),
            ("ZIP_CENTRAL_DIRECTORY_BOUNDARY", |end| {
                zip64(end).central_shift = [0, 1_u64.wrapping_neg()];
            }),
            ("ZIP_CENTRAL_HEADER_INVALID", |end| {
                zip64(end).central_shift = [1, 1_u64.wrapping_neg()];
            }),
            ("ZIP_CENTRAL_DIRECTORY_BOUNDARY", |end| {
                zip64(end).central_shift = [0, u64::MAX / 2];
            }),
        ],
    );
}

#[test]
fn a_central_zip64_field_has_exactly_the_values_left_to_it() {
    let size = u64::from(SIZE);
    let write = |member: &Member| archive(member, &CLASSIC_END);
    // Info-ZIP's -fz leaves only the uncompressed size to the field.
    let info_zip = Member {
        central: [SIZE, FULL, 0],
        central_extra: zip64_field(&[size]),
        ..plain()
    };
    accepted(&write(&info_zip), "ZIP64_UNSUPPORTED");
    let compressed = Member {
        central: [FULL, SIZE, 0],
        ..info_zip.clone()
    };
    accepted(&write(&compressed), "ZIP64_UNSUPPORTED");
    let all = Member {
        central: [FULL; 3],
        central_extra: zip64_field(&[size, size, 0]),
        ..plain()
    };
    accepted(&write(&all), "ZIP64_UNSUPPORTED");
    let mut with_disk = Member {
        disk: u16::MAX,
        ..all.clone()
    };
    with_disk.central_extra[2] = 28;
    with_disk.central_extra.extend([0; 4]);
    accepted(&write(&with_disk), "ZIP_MULTI_DISK_UNSUPPORTED");

    const INVALID: &str = "ZIP64_RECORD_INVALID";
    each_change_is_refused(
        &info_zip,
        write,
        &[
            // Absent, too short, too long, or twice.
            (INVALID, |member| member.central_extra.clear()),
            (INVALID, |member| member.central_extra = zip64_field(&[])),
            (INVALID, |member| {
                member.central_extra = vec![1, 0, 4, 0, SIZE as u8, 0, 0, 0];
            }),
            (INVALID, |member| {
                member.central_extra = zip64_field(&[SIZE.into(), SIZE.into()]);
            }),
            (INVALID, |member| {
                member.central_extra.extend(zip64_field(&[SIZE.into()]));
            }),
            // Nothing is left to it.
            (INVALID, |member| member.central = [SIZE, SIZE, 0]),
            (INVALID, |member| {
                member.central = [SIZE, SIZE, 0];
                member.central_extra = zip64_field(&[]);
            }),
            // The values are not the ones in the local header.
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.central_extra = zip64_field(&[u64::from(SIZE) + 1]);
            }),
            ("ZIP64_RECORD_INVALID", |member| {
                member.central = [FULL, FULL, 0];
            }),
        ],
    );
    each_change_is_refused(
        &with_disk,
        write,
        &[
            (INVALID, |member| member.disk = 0),
            ("ZIP_MULTI_DISK_UNSUPPORTED", |member| member.disk = 1),
            ("ZIP_MULTI_DISK_UNSUPPORTED", |member| {
                *member.central_extra.last_mut().unwrap() = 1;
            }),
            ("ZIP_PREFIX_UNSUPPORTED", |member| {
                member.central_extra[20] = 1;
            }),
            ("ZIP_ENTRY_OVERLAP", |member| {
                // Both sizes of the central directory and no other.
                member.central_extra[12] = 200;
                member.central_extra[4] = 200;
                member.local_flags = HAS_DESCRIPTOR;
                member.central_flags = HAS_DESCRIPTOR;
            }),
        ],
    );
}

#[test]
fn a_local_zip64_field_has_both_sizes_and_widens_the_descriptor() {
    let size = u64::from(SIZE);
    let write = |member: &Member| archive(member, &CLASSIC_END);
    // Python's force_zip64 to a seekable file: only the local header.
    let known = Member {
        local: [CRC, FULL, FULL],
        local_extra: zip64_field(&[size, size]),
        ..plain()
    };
    accepted(&write(&known), "ZIP64_UNSUPPORTED");
    // Commons Compress to a file: the field repeats the header's sizes.
    let repeated = Member {
        local: [CRC, SIZE, SIZE],
        ..known.clone()
    };
    accepted(&write(&repeated), "ZIP64_UNSUPPORTED");
    // Only if it repeats both, and not with a descriptor, whose width it
    // would leave open.
    each_change_is_refused(
        &repeated,
        write,
        &[
            ("ZIP64_RECORD_INVALID", |member| {
                member.local_extra = zip64_field(&[SIZE.into(), 5]);
            }),
            ("ZIP64_RECORD_INVALID", |member| {
                member.local_extra = zip64_field(&[5, SIZE.into()]);
            }),
            ("ZIP64_RECORD_INVALID", |member| member.local[1] = FULL),
            ("ZIP64_RECORD_INVALID", |member| member.local[2] = FULL),
            ("ZIP64_RECORD_INVALID", |member| {
                member.local_flags = HAS_DESCRIPTOR;
                member.central_flags = HAS_DESCRIPTOR;
                member.descriptor = descriptor(SIGNED, CRC, SIZES, true);
            }),
        ],
    );
    // The same to a stream, as ZipStream-PHP writes too.
    let streamed = Member {
        central_flags: HAS_DESCRIPTOR,
        local_flags: HAS_DESCRIPTOR,
        local: [0, FULL, FULL],
        local_extra: zip64_field(&[0, 0]),
        descriptor: descriptor(SIGNED, CRC, SIZES, true),
        ..plain()
    };
    assert!(accepted(&write(&streamed), "ZIP64_UNSUPPORTED").is_empty());
    // Without the signature, and with the sizes known.
    let unsigned = Member {
        descriptor: descriptor(None, CRC, SIZES, true),
        local_extra: zip64_field(&[size, size]),
        ..streamed.clone()
    };
    accepted(&write(&unsigned), "ZIP64_UNSUPPORTED");

    const INVALID: &str = "ZIP64_RECORD_INVALID";
    each_change_is_refused(
        &known,
        write,
        &[
            (INVALID, |member| member.local[1] = SIZE),
            (INVALID, |member| member.local[2] = SIZE),
            (INVALID, |member| {
                member.local_extra = zip64_field(&[SIZE.into()]);
            }),
            (INVALID, |member| {
                member.local_extra = zip64_field(&[SIZE.into(); 3]);
            }),
            (INVALID, |member| {
                member.local_extra.extend(zip64_field(&[SIZE.into(); 2]));
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra.clear();
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra = zip64_field(&[SIZE.into(), 5]);
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra = zip64_field(&[5, SIZE.into()]);
            }),
            // Zeros wait for a descriptor, and none is announced.
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra = zip64_field(&[0, 0]);
            }),
        ],
    );
    const LENGTH: &str = "ZIP_DATA_DESCRIPTOR_INVALID";
    const VALUES: &str = "ZIP_DATA_DESCRIPTOR_MISMATCH";
    each_change_is_refused(
        &streamed,
        write,
        &[
            // The local field and the descriptor go together.
            (LENGTH, |member| {
                member.descriptor = descriptor(SIGNED, CRC, SIZES, false);
            }),
            (LENGTH, |member| {
                member.descriptor = descriptor(None, CRC, SIZES, false);
            }),
            (LENGTH, |member| {
                member.local_extra.clear();
                member.local = [0, 0, 0];
            }),
            (LENGTH, |member| member.descriptor.clear()),
            (LENGTH, |member| {
                member.descriptor = descriptor(Some(CRC), CRC, SIZES, true);
            }),
            (VALUES, |member| {
                member.descriptor = descriptor(SIGNED, CRC ^ 1, SIZES, true);
            }),
            (VALUES, |member| {
                member.descriptor = descriptor(SIGNED, CRC, [5, SIZE.into()], true);
            }),
            (VALUES, |member| {
                member.descriptor = descriptor(SIGNED, CRC, [SIZE.into(), 5], true);
            }),
            (VALUES, |member| {
                // Only the upper half of a size differs.
                member.descriptor = descriptor(SIGNED, CRC, [SIZE.into(), 1 << 32 | 4], true);
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra = zip64_field(&[5, 0]);
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local_extra = zip64_field(&[0, 5]);
            }),
        ],
    );
}

#[test]
fn the_versions_may_differ_and_nothing_else_that_was_compared() {
    let write = |member: &Member| archive(member, &CLASSIC_END);
    // Java's zipfs: 20 in the central directory, 10 in the local header.
    let base = Member {
        local_version: 10,
        ..plain()
    };
    accepted(&write(&base), "ZIP_LOCAL_CENTRAL_MISMATCH");
    const MISMATCH: &str = "ZIP_LOCAL_CENTRAL_MISMATCH";
    each_change_is_refused(
        &base,
        write,
        &[
            (MISMATCH, |member| member.local_method = 8),
            (MISMATCH, |member| member.local_time = 1),
            (MISMATCH, |member| member.local_flags = 0x0800),
            (MISMATCH, |member| member.central_flags = 0x0800),
            (MISMATCH, |member| member.local_flags = 0x0001),
            (MISMATCH, |member| member.central_flags = 0x0001),
            (MISMATCH, |member| member.local_flags = 0x0002),
        ],
    );
}

#[test]
fn a_descriptor_only_the_local_header_announces_must_be_there() {
    let write = |member: &Member| archive(member, &CLASSIC_END);
    // fflate's streams.
    let base = Member {
        local_flags: HAS_DESCRIPTOR,
        local: [0, 0, 0],
        descriptor: descriptor(SIGNED, CRC, SIZES, false),
        ..plain()
    };
    const MISMATCH: &str = "ZIP_LOCAL_CENTRAL_MISMATCH";
    for local in [[0, 0, 0], [CRC, SIZE, SIZE]] {
        let member = Member {
            local,
            ..base.clone()
        };
        assert!(accepted(&write(&member), MISMATCH).is_empty());
    }
    each_change_is_refused(
        &base,
        write,
        &[
            ("ZIP_DATA_DESCRIPTOR_INVALID", |member| {
                // Even if the local header is complete.
                member.descriptor.clear();
                member.local = [CRC, SIZE, SIZE];
            }),
            ("ZIP_DATA_DESCRIPTOR_MISMATCH", |member| {
                member.descriptor = descriptor(SIGNED, CRC, [SIZE.into(), 5], false);
            }),
            ("ZIP_DATA_DESCRIPTOR_INVALID", |member| {
                member.descriptor.push(0);
            }),
            // Each local size is zero or right.
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local[1] = SIZE + 1;
            }),
            ("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH", |member| {
                member.local[2] = SIZE + 1;
            }),
            // The other way round, and together with another flag.
            (MISMATCH, |member| {
                member.local_flags = 0;
                member.central_flags = HAS_DESCRIPTOR;
            }),
            (MISMATCH, |member| {
                member.local_flags = HAS_DESCRIPTOR | 0x0800;
            }),
            (MISMATCH, |member| {
                member.local_flags = HAS_DESCRIPTOR;
                member.central_flags = 0x0800;
            }),
        ],
    );
}

#[test]
fn an_absent_descriptor_needs_a_complete_local_header() {
    let write = |member: &Member| archive(member, &CLASSIC_END);
    // Three entries of a LibreOffice test document.
    let base = Member {
        local_flags: HAS_DESCRIPTOR,
        central_flags: HAS_DESCRIPTOR,
        ..plain()
    };
    assert_eq!(
        accepted(&write(&base), "ZIP_DATA_DESCRIPTOR_INVALID"),
        [0],
        "the caller is told to check the data"
    );
    const INVALID: &str = "ZIP_DATA_DESCRIPTOR_INVALID";
    each_change_is_refused(
        &base,
        write,
        &[
            (INVALID, |member| member.local[0] = 0),
            (INVALID, |member| member.local[1] = 0),
            (INVALID, |member| member.local[2] = 0),
            (INVALID, |member| member.local = [0, 0, 0]),
            (INVALID, |member| member.descriptor.push(0)),
            // ZIP64 sizes are not a complete local header.
            (INVALID, |member| {
                member.local = [CRC, FULL, FULL];
                member.local_extra = zip64_field(&SIZES);
            }),
        ],
    );
    // A descriptor that is there is compared as before.
    refused(
        &write(&Member {
            descriptor: descriptor(SIGNED, CRC ^ 1, SIZES, false),
            ..base
        }),
        "ZIP_DATA_DESCRIPTOR_MISMATCH",
    );
}

#[track_caller]
fn refused_by_the_exact_reader(bytes: &[u8]) -> String {
    read_raw_zip(&mut Cursor::new(bytes))
        .unwrap_err()
        .to_string()
}

#[test]
fn classic_disks_and_counts_are_checked_without_zip64() {
    for end in [
        End {
            disks: [1, 0],
            ..CLASSIC_END
        },
        End {
            disks: [0, 1],
            ..CLASSIC_END
        },
        End {
            entries: [2, 1],
            ..CLASSIC_END
        },
    ] {
        let bytes = archive(&plain(), &end);
        assert_eq!(read(&bytes).unwrap_err(), "ZIP_MULTI_DISK_UNSUPPORTED");
        assert_eq!(
            refused_by_the_exact_reader(&bytes),
            "ZIP_MULTI_DISK_UNSUPPORTED"
        );
    }
}

#[test]
fn a_full_classic_field_needs_a_zip64_end_record() {
    for end in [
        End {
            entries: [u16::MAX; 2],
            ..CLASSIC_END
        },
        End {
            central: [Some(FULL), None],
            ..CLASSIC_END
        },
        End {
            central: [None, Some(FULL)],
            ..CLASSIC_END
        },
    ] {
        let bytes = archive(&plain(), &end);
        assert_eq!(read(&bytes).unwrap_err(), "ZIP64_UNSUPPORTED");
        assert_eq!(refused_by_the_exact_reader(&bytes), "ZIP64_UNSUPPORTED");
    }
}

#[test]
fn the_exact_reader_refuses_each_full_central_field() {
    for central in [[FULL, SIZE, 0], [SIZE, FULL, 0], [SIZE, SIZE, FULL]] {
        let bytes = archive(&Member { central, ..plain() }, &CLASSIC_END);
        assert_eq!(refused_by_the_exact_reader(&bytes), "ZIP64_UNSUPPORTED");
    }
}

#[test]
fn an_archive_comment_may_follow_zip64_records() {
    let end = End {
        zip64: Some(ZIP64_END),
        ..CLASSIC_END
    };
    let mut bytes = archive(&plain(), &end);
    let at = bytes.len() - 2;
    bytes[at] = 3;
    bytes.extend(b"abc");
    assert_eq!(read(&bytes).unwrap().report.archive_comment_bytes, 3);
}

fn commented(comment: &[u8]) -> Vec<u8> {
    let mut bytes = archive(&plain(), &CLASSIC_END);
    let at = bytes.len() - 2;
    bytes[at..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    bytes.extend(comment);
    bytes
}

#[test]
fn a_second_end_record_can_hide_the_directory() {
    let mut second = [0; 22];
    second[..4].copy_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    for comment in [b"ordinary comment".as_slice(), &second[..4], &second[..21]] {
        let report = read(&commented(comment)).unwrap().report;
        assert_eq!(report.entry_count, 1);
        assert_eq!(report.archive_comment_bytes, comment.len() as u64);
    }
    // A full record with a comment one byte shorter or longer than what
    // follows it. The exact reader still finds the original directory.
    let plain = commented(&[]);
    let mut short = plain[plain.len() - 22..].to_vec();
    short.push(0);
    second[20] = 1;
    for comment in [short.as_slice(), &second] {
        let bytes = commented(comment);
        assert_eq!(read(&bytes).unwrap_err(), "ZIP_EOCD_MISSING");
        assert_eq!(
            read_raw_zip(&mut Cursor::new(bytes)).unwrap().entry_count,
            1
        );
    }
    // A complete, empty directory at the end hides the entry as well.
    let offset = plain.len() as u32;
    second[16..20].copy_from_slice(&offset.to_le_bytes());
    second[20] = 0;
    assert_eq!(read(&commented(&second)).unwrap_err(), "ZIP_EOCD_MISSING");
}

/// An archive stored in the package has an end record of its own.
#[test]
fn an_end_record_inside_an_entry_is_not_the_archives() {
    let mut member = plain();
    member.local_extra = [0x99, 0x99, 22, 0].to_vec();
    member.local_extra.extend(EOCD_SIGNATURE.to_le_bytes());
    member.local_extra.extend([0; 18]);
    let bytes = archive(&member, &CLASSIC_END);
    assert_eq!(read(&bytes).unwrap().report.entry_count, 1);
}

#[test]
fn an_archive_too_short_for_a_locator_is_read() {
    let mut bytes = EOCD_SIGNATURE.to_le_bytes().to_vec();
    bytes.extend([0; 18]);
    assert_eq!(read(&bytes).unwrap().report.entry_count, 0);
}

#[test]
fn a_zip64_archive_may_have_as_many_entries_as_the_limit() {
    let end = End {
        zip64: Some(ZIP64_END),
        ..CLASSIC_END
    };
    let bytes = archive(&plain(), &end);
    let read = |max| {
        read_raw_zip_for_validation(&mut Cursor::new(&bytes), &ExecutionControl::default(), max)
    };
    assert!(read(1).is_ok());
    let error = read(0).unwrap_err();
    let expected = Diagnostic::error("LIMIT_ENTRY_COUNT_EXCEEDED").boundary("entries", 1, 0);
    assert_eq!(error.diagnostic(), &expected);
}

#[test]
fn the_local_date_and_crc_are_compared() {
    let mut bytes = archive(&plain(), &CLASSIC_END);
    bytes[12] ^= 1;
    assert_eq!(read(&bytes).unwrap_err(), "ZIP_LOCAL_CENTRAL_MISMATCH");
    let bytes = archive(
        &Member {
            local: [CRC ^ 1, SIZE, SIZE],
            ..plain()
        },
        &CLASSIC_END,
    );
    assert_eq!(
        read(&bytes).unwrap_err(),
        "ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH"
    );
}

#[test]
fn local_zip64_sizes_have_their_own_order() {
    // As Python's force_zip64 writes a deflated entry to a file.
    let member = Member {
        local: [CRC, FULL, FULL],
        local_extra: zip64_field(&[5, SIZE.into()]),
        central: [SIZE, 5, 0],
        ..plain()
    };
    let archive = read(&archive(&member, &CLASSIC_END)).unwrap();
    assert_eq!(archive.report.entries[0].uncompressed_bytes, 5);
}

#[test]
fn a_wide_descriptor_is_compared_in_full() {
    for sizes in [[1 << 32 | 4, 4], [4, 1 << 32 | 4]] {
        let member = Member {
            central_flags: HAS_DESCRIPTOR,
            local_flags: HAS_DESCRIPTOR,
            local: [0, FULL, FULL],
            local_extra: zip64_field(&[0, 0]),
            descriptor: descriptor(SIGNED, CRC, sizes, true),
            ..plain()
        };
        assert_eq!(
            read(&archive(&member, &CLASSIC_END)).unwrap_err(),
            "ZIP_DATA_DESCRIPTOR_MISMATCH"
        );
    }
}

#[test]
fn another_extra_field_may_follow_the_zip64_one() {
    // Info-ZIP's -fz without -X adds a timestamp field.
    let other = [0x55, 0x54, 1, 0, 0];
    let mut local_extra = zip64_field(&[SIZE.into(), SIZE.into()]);
    local_extra.extend(other);
    let mut central_extra = zip64_field(&[SIZE.into()]);
    central_extra.extend(other);
    let member = Member {
        local: [CRC, FULL, FULL],
        local_extra,
        central: [SIZE, FULL, 0],
        central_extra,
        ..plain()
    };
    accepted(&archive(&member, &CLASSIC_END), "ZIP64_UNSUPPORTED");
}

#[test]
fn an_absent_descriptor_is_reported_by_central_index() {
    // `x` with no descriptor stands second in the file and first in the
    // central directory.
    let one = |flags| {
        archive(
            &Member {
                local_flags: flags,
                central_flags: flags,
                ..plain()
            },
            &CLASSIC_END,
        )
    };
    let (first, second) = (one(0), one(HAS_DESCRIPTOR));
    let local = 30 + 1 + DATA.len();
    let central = 46 + 1;
    let mut bytes = first[..local].to_vec();
    bytes.extend(&second[..local]);
    let mut b = second[local..local + central].to_vec();
    b[42] = local as u8;
    bytes.extend(b);
    bytes.extend(&first[local..local + central]);
    let mut end = first[local + central..].to_vec();
    end[8] = 2;
    end[10] = 2;
    end[12] = 2 * central as u8;
    end[16] = 2 * local as u8;
    bytes.extend(end);
    assert_eq!(read(&bytes).unwrap().without_descriptor, [0]);
}

#[test]
fn a_narrow_descriptor_needs_no_signature_and_has_a_fixed_length() {
    let base = Member {
        central_flags: HAS_DESCRIPTOR,
        local_flags: HAS_DESCRIPTOR,
        local: [0, 0, 0],
        descriptor: descriptor(None, CRC, SIZES, false),
        ..plain()
    };
    let bytes = archive(&base, &CLASSIC_END);
    assert_eq!(
        read(&bytes).unwrap().report.entries[0].data_descriptor_bytes,
        12
    );
    assert!(read_raw_zip(&mut Cursor::new(bytes)).is_ok());
    let mut long = base;
    long.descriptor.extend([0; 8]);
    let bytes = archive(&long, &CLASSIC_END);
    assert_eq!(read(&bytes).unwrap_err(), "ZIP_DATA_DESCRIPTOR_INVALID");
}
