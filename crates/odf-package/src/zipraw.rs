use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const DATA_DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const HAS_DESCRIPTOR: u16 = 0x0008;

/// Which archives are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The form an editor may rewrite: no ZIP64, and both headers of an
    /// entry have the same version, flags, method and time.
    Exact,
    /// Also what [`read_raw_zip_for_validation`] describes.
    Validation {
        /// Checked before a ZIP64 entry count is used.
        max_entries: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawZipReport {
    pub source_bytes: u64,
    pub entry_count: u64,
    pub central_directory_offset: u64,
    pub central_directory_bytes: u64,
    pub central_directory_sha256: String,
    pub archive_comment_sha256: String,
    pub archive_comment_bytes: u64,
    pub entries: Vec<RawEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawEntry {
    pub central_index: u64,
    pub local_order: u64,
    pub name: String,
    pub version_made_by: u16,
    pub version_needed: u16,
    pub local_version_needed: u16,
    pub flags: u16,
    pub compression_method: u16,
    pub modified_time: u16,
    pub modified_date: u16,
    pub crc32: u32,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub internal_attributes: u16,
    pub external_attributes: u32,
    pub local_header_offset: u64,
    pub data_start: u64,
    pub raw_payload_sha256: String,
    pub central_extra_sha256: String,
    pub local_extra_sha256: String,
    pub entry_comment_sha256: String,
    pub central_record_sha256: String,
    pub local_record_sha256: String,
    pub data_descriptor_sha256: Option<String>,
    pub data_descriptor_bytes: u64,
}

#[derive(Debug)]
struct CentralEntry {
    central_index: u64,
    name_bytes: Vec<u8>,
    name: String,
    version_made_by: u16,
    version_needed: u16,
    flags: u16,
    method: u16,
    modified_time: u16,
    modified_date: u16,
    crc32: u32,
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    internal_attributes: u16,
    external_attributes: u32,
    local_header_offset: u64,
    central_extra_sha256: String,
    entry_comment_sha256: String,
    central_record_sha256: String,
}

/// The end of the archive, with every ZIP64 value resolved.
#[derive(Debug)]
struct Eocd {
    /// Where the central directory must end.
    offset: u64,
    entries: u64,
    central_size: u64,
    central_offset: u64,
    comment: Vec<u8>,
}

/// The classic end record's own fields.
struct ClassicEnd {
    offset: u64,
    disk: u16,
    central_disk: u16,
    disk_entries: u16,
    entries: u16,
    central_size: u32,
    central_offset: u32,
}

/// What [`read_raw_zip_for_validation`] returns.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationZip {
    pub report: RawZipReport,
    /// Indexes into `report.entries` of the entries that announce a data
    /// descriptor and have none. Nothing here has compared their data with
    /// their headers: the caller must decompress each of them and check its
    /// size and CRC-32, whether or not it uses the entry.
    pub without_descriptor: Vec<usize>,
}

/// Reads a non-ZIP64, single-disk ZIP archive, computing a SHA-256 for
/// each raw compressed payload.
///
/// This function does not decompress entries, and never loads the whole
/// archive or the central directory into memory at once.
pub fn read_raw_zip<R: Read + Seek>(reader: &mut R) -> Result<RawZipReport> {
    read_raw_zip_with_control(reader, &ExecutionControl::default())
}

#[doc(hidden)]
pub fn read_raw_zip_with_control<R: Read + Seek>(
    reader: &mut R,
    control: &ExecutionControl,
) -> Result<RawZipReport> {
    read_archive(reader, control, Reading::Exact).map(|archive| archive.report)
}

/// [`read_raw_zip`] for a caller that only validates. It also reads four
/// forms that writers of ODF packages produce, and checks what they add
/// against the central directory:
///
/// - ZIP64, on one disk. The end records must agree with each other, and a
///   ZIP64 field must hold exactly the values its header leaves to it; a
///   local one may instead repeat both sizes if there is no descriptor.
/// - Two headers of an entry that need different versions to extract.
/// - A data descriptor that only the local header announces. The sizes in
///   that header are zero or the right ones.
/// - A data descriptor that both headers announce and that is absent, if
///   the local header has the CRC-32 and both sizes, not in a ZIP64 field.
///   See [`ValidationZip::without_descriptor`].
///
/// An archive in one of these forms is not one to rewrite: [`read_raw_zip`]
/// refuses them all. A ZIP64 end record with more than `max_entries`
/// entries is refused before its central directory is read.
///
/// It refuses one form that [`read_raw_zip`] reads: an archive comment with
/// a second end record that has the wrong comment length or no entries.
#[doc(hidden)]
pub fn read_raw_zip_for_validation<R: Read + Seek>(
    reader: &mut R,
    control: &ExecutionControl,
    max_entries: u64,
) -> Result<ValidationZip> {
    read_archive(reader, control, Reading::Validation { max_entries })
}

fn read_archive<R: Read + Seek>(
    reader: &mut R,
    control: &ExecutionControl,
    reading: Reading,
) -> Result<ValidationZip> {
    control.check()?;
    let source_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let eocd = read_eocd(reader, source_bytes, reading)?;
    let central_offset = eocd.central_offset;
    let central_bytes = eocd.central_size;
    if central_offset
        .checked_add(central_bytes)
        .is_none_or(|end| end != eocd.offset)
    {
        return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
    }

    let (central_entries, central_sha) =
        read_central_entries(reader, &eocd, source_bytes, control, reading)?;
    let (entries, without_descriptor) =
        read_local_entries(reader, central_entries, central_offset, control, reading)?;

    Ok(ValidationZip {
        report: RawZipReport {
            source_bytes,
            entry_count: eocd.entries,
            central_directory_offset: central_offset,
            central_directory_bytes: central_bytes,
            central_directory_sha256: central_sha,
            archive_comment_sha256: sha256(&eocd.comment),
            archive_comment_bytes: eocd.comment.len() as u64,
            entries,
        },
        without_descriptor,
    })
}

fn read_eocd<R: Read + Seek>(reader: &mut R, source_bytes: u64, reading: Reading) -> Result<Eocd> {
    if source_bytes < 22 {
        return Err(PackageError::code("ZIP_EOCD_MISSING"));
    }
    let tail_len = source_bytes.min(22 + u64::from(u16::MAX)) as usize;
    reader
        .seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let mut tail = vec![0u8; tail_len];
    reader
        .read_exact(&mut tail)
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;

    let mut ends = (0..=tail_len - 22)
        .rev()
        .filter(|&pos| le_u32(&tail[pos..]) == EOCD_SIGNATURE);
    let reaches_end = |&pos: &usize| pos + 22 + usize::from(le_u16(&tail[pos + 20..])) == tail_len;
    let missing = || PackageError::code("ZIP_EOCD_MISSING");
    let pos = if reading == Reading::Exact {
        ends.find(reaches_end).ok_or_else(missing)?
    } else {
        // The ODF Toolkit uses the last signature with room for a record.
        // Do not fall back to an earlier one if its comment length is wrong,
        // or if its directory is empty and hides another one.
        let last = ends.next().ok_or_else(missing)?;
        let empty = le_u16(&tail[last + 10..]) == 0;
        if !reaches_end(&last) || empty && ends.next().is_some() {
            return Err(missing());
        }
        last
    };
    let end = ClassicEnd {
        offset: source_bytes - tail_len as u64 + pos as u64,
        disk: le_u16(&tail[pos + 4..pos + 6]),
        central_disk: le_u16(&tail[pos + 6..pos + 8]),
        disk_entries: le_u16(&tail[pos + 8..pos + 10]),
        entries: le_u16(&tail[pos + 10..pos + 12]),
        central_size: le_u32(&tail[pos + 12..pos + 16]),
        central_offset: le_u32(&tail[pos + 16..pos + 20]),
    };
    let comment = tail[pos + 22..].to_vec();
    if let Reading::Validation { max_entries } = reading
        && let Some(eocd) = read_zip64_end(reader, &end, comment.clone(), max_entries)?
    {
        return Ok(eocd);
    }
    if end.disk != 0 || end.central_disk != 0 || end.disk_entries != end.entries {
        return Err(PackageError::code("ZIP_MULTI_DISK_UNSUPPORTED"));
    }
    if end.entries == u16::MAX || end.central_size == u32::MAX || end.central_offset == u32::MAX {
        return Err(PackageError::code("ZIP64_UNSUPPORTED"));
    }

    Ok(Eocd {
        offset: end.offset,
        entries: u64::from(end.entries),
        central_size: u64::from(end.central_size),
        central_offset: u64::from(end.central_offset),
        comment,
    })
}

const ZIP64_LOCATOR_BYTES: usize = 20;
/// A ZIP64 end record without the optional data after it, which is not read.
const ZIP64_EOCD_BYTES: usize = 56;

/// The ZIP64 end record, if a locator stands right before the classic one.
/// Some readers use the locator whenever it is there, others only when a
/// classic field asks for it, so the two records must give the same values:
/// a classic field either leaves its value to ZIP64 or repeats it.
fn read_zip64_end<R: Read + Seek>(
    reader: &mut R,
    end: &ClassicEnd,
    comment: Vec<u8>,
    max_entries: u64,
) -> Result<Option<Eocd>> {
    let Some(locator_offset) = end.offset.checked_sub(ZIP64_LOCATOR_BYTES as u64) else {
        return Ok(None);
    };
    let locator = read_at::<ZIP64_LOCATOR_BYTES, _>(reader, locator_offset)?;
    if le_u32(&locator[0..4]) != ZIP64_LOCATOR_SIGNATURE {
        return Ok(None);
    }
    let invalid = || PackageError::code("ZIP64_RECORD_INVALID");
    let offset = le_u64(&locator[8..16]);
    if le_u32(&locator[4..8]) != 0
        || le_u32(&locator[16..20]) != 1
        || offset.checked_add(ZIP64_EOCD_BYTES as u64) != Some(locator_offset)
    {
        return Err(invalid());
    }
    let record = read_at::<ZIP64_EOCD_BYTES, _>(reader, offset)?;
    let disk_entries = le_u64(&record[24..32]);
    let entries = le_u64(&record[32..40]);
    let central_size = le_u64(&record[40..48]);
    let central_offset = le_u64(&record[48..56]);
    let agrees16 = |classic: u16, value: u64| classic == u16::MAX || u64::from(classic) == value;
    let agrees32 = |classic: u32, value: u64| classic == u32::MAX || u64::from(classic) == value;
    if le_u32(&record[0..4]) != ZIP64_EOCD_SIGNATURE
        || le_u64(&record[4..12]) != ZIP64_EOCD_BYTES as u64 - 12
        || le_u32(&record[16..20]) != 0
        || le_u32(&record[20..24]) != 0
        || disk_entries != entries
        || !agrees16(end.disk, 0)
        || !agrees16(end.central_disk, 0)
        || !agrees16(end.disk_entries, entries)
        || !agrees16(end.entries, entries)
        || !agrees32(end.central_size, central_size)
        || !agrees32(end.central_offset, central_offset)
    {
        return Err(invalid());
    }
    if entries > max_entries {
        return Err(PackageError::new(
            Diagnostic::error("LIMIT_ENTRY_COUNT_EXCEEDED").boundary(
                "entries",
                entries,
                max_entries,
            ),
        ));
    }
    Ok(Some(Eocd {
        offset,
        entries,
        central_size,
        central_offset,
        comment,
    }))
}

fn read_central_entries<R: Read + Seek>(
    reader: &mut R,
    eocd: &Eocd,
    source_bytes: u64,
    control: &ExecutionControl,
    reading: Reading,
) -> Result<(Vec<CentralEntry>, String)> {
    let central_offset = eocd.central_offset;
    let central_size = eocd.central_size;
    if central_offset > source_bytes || central_size > source_bytes - central_offset {
        return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
    }
    reader
        .seek(SeekFrom::Start(central_offset))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;

    // No more than the directory has room for, whatever count it claims.
    let possible = eocd.entries.min(central_size / 46);
    let mut entries = Vec::with_capacity(usize::try_from(possible).unwrap_or(0));
    let mut central_hasher = Sha256::new();
    let mut consumed = 0u64;
    let mut offsets = BTreeSet::new();
    for central_index in 0..eocd.entries {
        control.check()?;
        let fixed = read_hashed::<46, _>(reader, &mut central_hasher)?;
        consumed += 46;
        if le_u32(&fixed[0..4]) != CENTRAL_SIGNATURE {
            return Err(PackageError::code("ZIP_CENTRAL_HEADER_INVALID"));
        }
        let version_made_by = le_u16(&fixed[4..6]);
        let version_needed = le_u16(&fixed[6..8]);
        let flags = le_u16(&fixed[8..10]);
        let method = le_u16(&fixed[10..12]);
        let modified_time = le_u16(&fixed[12..14]);
        let modified_date = le_u16(&fixed[14..16]);
        let crc32 = le_u32(&fixed[16..20]);
        let compressed_field = le_u32(&fixed[20..24]);
        let uncompressed_field = le_u32(&fixed[24..28]);
        let name_len = usize::from(le_u16(&fixed[28..30]));
        let extra_len = usize::from(le_u16(&fixed[30..32]));
        let comment_len = usize::from(le_u16(&fixed[32..34]));
        let disk_start = le_u16(&fixed[34..36]);
        let internal_attributes = le_u16(&fixed[36..38]);
        let external_attributes = le_u32(&fixed[38..42]);
        let offset_field = le_u32(&fixed[42..46]);
        if disk_start != 0 && !(disk_start == u16::MAX && reading != Reading::Exact) {
            return Err(PackageError::code("ZIP_MULTI_DISK_UNSUPPORTED"));
        }
        if reading == Reading::Exact
            && [compressed_field, uncompressed_field, offset_field].contains(&u32::MAX)
        {
            return Err(PackageError::code("ZIP64_UNSUPPORTED"));
        }
        let variable_len = name_len
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| PackageError::code("ZIP_CENTRAL_HEADER_INVALID"))?;
        consumed = consumed
            .checked_add(variable_len as u64)
            .ok_or_else(|| PackageError::code("ZIP_CENTRAL_HEADER_INVALID"))?;
        if consumed > central_size {
            return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
        }
        let variable = read_hashed_vec(reader, variable_len, &mut central_hasher)?;
        let mut record_hasher = Sha256::new();
        record_hasher.update(fixed);
        record_hasher.update(&variable);
        let name_bytes = variable[..name_len].to_vec();
        let extra = &variable[name_len..name_len + extra_len];
        let comment = &variable[name_len + extra_len..];
        // The ZIP64 field has the values the header leaves to it, in this
        // order, and nothing else.
        let mut zip64 = Zip64Values::new(zip64_extra(extra, reading)?);
        let uncompressed_bytes = zip64.resolve(uncompressed_field)?;
        let compressed_bytes = zip64.resolve(compressed_field)?;
        let local_header_offset = zip64.resolve(offset_field)?;
        zip64.finish(disk_start)?;
        let name = decode_name(&name_bytes, flags)?;
        if !offsets.insert(local_header_offset) {
            return Err(PackageError::code("ZIP_LOCAL_HEADER_ALIAS"));
        }

        entries.push(CentralEntry {
            central_index,
            name_bytes,
            name,
            version_made_by,
            version_needed,
            flags,
            method,
            modified_time,
            modified_date,
            crc32,
            compressed_bytes,
            uncompressed_bytes,
            internal_attributes,
            external_attributes,
            local_header_offset,
            central_extra_sha256: sha256(extra),
            entry_comment_sha256: sha256(comment),
            central_record_sha256: hex_digest(record_hasher.finalize().into()),
        });
    }
    if consumed != central_size {
        return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
    }
    Ok((
        entries,
        hex_digest(<[u8; 32]>::from(central_hasher.finalize())),
    ))
}

fn read_local_entries<R: Read + Seek>(
    reader: &mut R,
    entries: Vec<CentralEntry>,
    central_offset: u64,
    control: &ExecutionControl,
    reading: Reading,
) -> Result<(Vec<RawEntry>, Vec<usize>)> {
    let mut physical = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.local_header_offset, index))
        .collect::<Vec<_>>();
    physical.sort_unstable();
    if physical.first().is_some_and(|(offset, _)| *offset != 0) {
        return Err(PackageError::code("ZIP_PREFIX_UNSUPPORTED"));
    }

    let mut local_order = vec![0u64; entries.len()];
    let mut next_boundary = vec![central_offset; entries.len()];
    for (order, &(_, index)) in physical.iter().enumerate() {
        local_order[index] = order as u64;
        next_boundary[index] = physical
            .get(order + 1)
            .map_or(central_offset, |(offset, _)| *offset);
    }

    let mut output = Vec::with_capacity(entries.len());
    let mut without_descriptor = Vec::new();
    for (index, entry) in entries.into_iter().enumerate() {
        control.check()?;
        reader
            .seek(SeekFrom::Start(entry.local_header_offset))
            .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
        let mut fixed = [0u8; 30];
        reader
            .read_exact(&mut fixed)
            .map_err(|_| PackageError::code("ZIP_LOCAL_HEADER_TRUNCATED"))?;
        if le_u32(&fixed[0..4]) != LOCAL_SIGNATURE {
            return Err(PackageError::code("ZIP_LOCAL_HEADER_INVALID"));
        }
        let local_version_needed = le_u16(&fixed[4..6]);
        let flags = le_u16(&fixed[6..8]);
        let method = le_u16(&fixed[8..10]);
        let modified_time = le_u16(&fixed[10..12]);
        let modified_date = le_u16(&fixed[12..14]);
        let local_crc32 = le_u32(&fixed[14..18]);
        let compressed_field = le_u32(&fixed[18..22]);
        let uncompressed_field = le_u32(&fixed[22..26]);
        let name_len = usize::from(le_u16(&fixed[26..28]));
        let extra_len = usize::from(le_u16(&fixed[28..30]));
        // A descriptor that only the local header announces must be there.
        let same_flags = flags == entry.flags
            || reading != Reading::Exact && flags == entry.flags | HAS_DESCRIPTOR;
        if (local_version_needed != entry.version_needed && reading == Reading::Exact)
            || !same_flags
            || method != entry.method
            || modified_time != entry.modified_time
            || modified_date != entry.modified_date
        {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_LOCAL_CENTRAL_MISMATCH").part(entry.name),
            ));
        }
        let variable_len = name_len
            .checked_add(extra_len)
            .ok_or_else(|| PackageError::code("ZIP_LOCAL_HEADER_INVALID"))?;
        let mut variable = vec![0u8; variable_len];
        reader
            .read_exact(&mut variable)
            .map_err(|_| PackageError::code("ZIP_LOCAL_HEADER_TRUNCATED"))?;
        if variable[..name_len] != entry.name_bytes {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_LOCAL_CENTRAL_NAME_MISMATCH").part(entry.name),
            ));
        }
        let local_extra = &variable[name_len..];
        let zip64 = zip64_extra(local_extra, reading)?;
        let has_descriptor = flags & HAS_DESCRIPTOR != 0;
        // The local field always has both sizes, and it alone tells a
        // reader that the descriptor's sizes are 64-bit. Commons Compress
        // reserves it before it knows the sizes, and leaves it there when
        // they fit the header after all: then both say the same.
        let wide = zip64.is_some();
        let classic = (u64::from(compressed_field), u64::from(uncompressed_field));
        let left_to_zip64 = (compressed_field, uncompressed_field) == (u32::MAX, u32::MAX);
        let (local_compressed, local_uncompressed) = match zip64 {
            None => classic,
            Some(values) => {
                let sizes = (values.len() == 16)
                    .then(|| (le_u64(&values[8..16]), le_u64(&values[0..8])))
                    .filter(|sizes| left_to_zip64 || !has_descriptor && *sizes == classic);
                sizes.ok_or_else(|| {
                    PackageError::new(Diagnostic::error("ZIP64_RECORD_INVALID").part(&entry.name))
                })?
            }
        };
        if !has_descriptor
            && (local_crc32 != entry.crc32
                || local_compressed != entry.compressed_bytes
                || local_uncompressed != entry.uncompressed_bytes)
        {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH").part(entry.name),
            ));
        }
        if has_descriptor && local_crc32 != 0 && local_crc32 != entry.crc32 {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_LOCAL_DESCRIPTOR_CRC_MISMATCH").part(entry.name),
            ));
        }
        // Sizes that are left to the descriptor are zero. This is asked only
        // of the headers the exact reader refuses: it does not compare them.
        let left_or_same = |local: u64, central: u64| local == 0 || local == central;
        if has_descriptor
            && (wide || flags != entry.flags)
            && !(left_or_same(local_compressed, entry.compressed_bytes)
                && left_or_same(local_uncompressed, entry.uncompressed_bytes))
        {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH").part(entry.name),
            ));
        }
        let data_start = entry
            .local_header_offset
            .checked_add(30 + variable_len as u64)
            .ok_or_else(|| PackageError::code("ZIP_ENTRY_BOUNDARY"))?;
        let data_end = data_start
            .checked_add(entry.compressed_bytes)
            .ok_or_else(|| PackageError::code("ZIP_ENTRY_BOUNDARY"))?;
        let boundary = next_boundary[index];
        if data_end > boundary {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_ENTRY_OVERLAP").part(entry.name),
            ));
        }
        let descriptor_bytes = boundary - data_end;
        let descriptor_absent = reading != Reading::Exact
            && descriptor_bytes == 0
            && has_descriptor
            && entry.flags & HAS_DESCRIPTOR != 0
            && !wide
            && local_crc32 == entry.crc32
            && local_compressed == entry.compressed_bytes
            && local_uncompressed == entry.uncompressed_bytes;
        let descriptor = if descriptor_absent {
            without_descriptor.push(index);
            None
        } else if has_descriptor {
            read_descriptor(reader, data_end, descriptor_bytes, wide, &entry)?
        } else if descriptor_bytes == 0 {
            None
        } else {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_UNCLASSIFIED_LOCAL_GAP").part(entry.name),
            ));
        };
        let raw_payload_sha256 =
            sha256_region(reader, data_start, entry.compressed_bytes, control)?;
        let local_record_sha256 = sha256_region(
            reader,
            entry.local_header_offset,
            boundary - entry.local_header_offset,
            control,
        )?;

        output.push(RawEntry {
            central_index: entry.central_index,
            local_order: local_order[index],
            name: entry.name,
            version_made_by: entry.version_made_by,
            version_needed: entry.version_needed,
            local_version_needed,
            flags: entry.flags,
            compression_method: entry.method,
            modified_time: entry.modified_time,
            modified_date: entry.modified_date,
            crc32: entry.crc32,
            compressed_bytes: entry.compressed_bytes,
            uncompressed_bytes: entry.uncompressed_bytes,
            internal_attributes: entry.internal_attributes,
            external_attributes: entry.external_attributes,
            local_header_offset: entry.local_header_offset,
            data_start,
            raw_payload_sha256,
            central_extra_sha256: entry.central_extra_sha256,
            local_extra_sha256: sha256(local_extra),
            entry_comment_sha256: entry.entry_comment_sha256,
            central_record_sha256: entry.central_record_sha256,
            local_record_sha256,
            data_descriptor_sha256: descriptor,
            data_descriptor_bytes: descriptor_bytes,
        });
    }
    Ok((output, without_descriptor))
}

/// A data descriptor of `len` bytes: a CRC-32 and two sizes, of 8 bytes each
/// if `wide` and 4 otherwise, after a signature if there is room for one.
fn read_descriptor<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    wide: bool,
    entry: &CentralEntry,
) -> Result<Option<String>> {
    let signed = match (len, wide) {
        (12, false) | (20, true) => false,
        (16, false) | (24, true) => true,
        _ => {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_DATA_DESCRIPTOR_INVALID").part(&entry.name),
            ));
        }
    };
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let mut bytes = vec![0u8; len as usize];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| PackageError::code("ZIP_DATA_DESCRIPTOR_INVALID"))?;
    let value = if signed {
        if le_u32(&bytes[0..4]) != DATA_DESCRIPTOR_SIGNATURE {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_DATA_DESCRIPTOR_INVALID").part(&entry.name),
            ));
        }
        &bytes[4..]
    } else {
        &bytes[..]
    };
    let (compressed_bytes, uncompressed_bytes) = if wide {
        (le_u64(&value[4..12]), le_u64(&value[12..20]))
    } else {
        (
            u64::from(le_u32(&value[4..8])),
            u64::from(le_u32(&value[8..12])),
        )
    };
    if le_u32(&value[0..4]) != entry.crc32
        || compressed_bytes != entry.compressed_bytes
        || uncompressed_bytes != entry.uncompressed_bytes
    {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_DATA_DESCRIPTOR_MISMATCH").part(&entry.name),
        ));
    }
    Ok(Some(sha256(&bytes)))
}

/// Checks that `extra` is a sequence of whole fields, and returns the
/// contents of its ZIP64 field. [`Reading::Exact`] refuses that field; no
/// header has two.
fn zip64_extra(extra: &[u8], reading: Reading) -> Result<Option<&[u8]>> {
    let mut zip64 = None;
    let mut pos = 0usize;
    while pos < extra.len() {
        if extra.len() - pos < 4 {
            return Err(PackageError::code("ZIP_EXTRA_FIELD_INVALID"));
        }
        let id = le_u16(&extra[pos..pos + 2]);
        let len = usize::from(le_u16(&extra[pos + 2..pos + 4]));
        pos += 4;
        if len > extra.len() - pos {
            return Err(PackageError::code("ZIP_EXTRA_FIELD_INVALID"));
        }
        if id == ZIP64_EXTRA_ID {
            if reading == Reading::Exact {
                return Err(PackageError::code("ZIP64_UNSUPPORTED"));
            }
            if zip64.replace(&extra[pos..pos + len]).is_some() {
                return Err(PackageError::code("ZIP64_RECORD_INVALID"));
            }
        }
        pos += len;
    }
    Ok(zip64)
}

/// The values of a central directory entry's ZIP64 field, taken in order by
/// the header fields that hold their type's largest value.
struct Zip64Values<'a> {
    field: Option<&'a [u8]>,
    taken: usize,
}

impl<'a> Zip64Values<'a> {
    fn new(field: Option<&'a [u8]>) -> Self {
        Self { field, taken: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let value = self
            .field
            .and_then(|field| field.get(self.taken..self.taken + len))
            .ok_or_else(|| PackageError::code("ZIP64_RECORD_INVALID"))?;
        self.taken += len;
        Ok(value)
    }

    fn resolve(&mut self, field: u32) -> Result<u64> {
        if field == u32::MAX {
            self.take(8).map(le_u64)
        } else {
            Ok(u64::from(field))
        }
    }

    /// The disk number is the last value. A field that was not asked for, or
    /// that holds more than was asked for, may mean something else to
    /// another reader.
    fn finish(mut self, disk_start: u16) -> Result<()> {
        if disk_start == u16::MAX && le_u32(self.take(4)?) != 0 {
            return Err(PackageError::code("ZIP_MULTI_DISK_UNSUPPORTED"));
        }
        if self
            .field
            .is_some_and(|field| field.len() != self.taken || self.taken == 0)
        {
            return Err(PackageError::code("ZIP64_RECORD_INVALID"));
        }
        Ok(())
    }
}

fn decode_name(bytes: &[u8], flags: u16) -> Result<String> {
    let name =
        std::str::from_utf8(bytes).map_err(|_| PackageError::code("ZIP_ENTRY_NAME_NOT_UTF8"))?;
    if flags & 0x0800 == 0 && !name.is_ascii() {
        return Err(PackageError::code("ZIP_ENTRY_ENCODING_AMBIGUOUS"));
    }
    Ok(name.to_owned())
}

fn sha256_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    control: &ExecutionControl,
) -> Result<String> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let mut remaining = len;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        control.check()?;
        let take = remaining.min(buffer.len() as u64) as usize;
        reader
            .read_exact(&mut buffer[..take])
            .map_err(|_| PackageError::code("ZIP_ENTRY_TRUNCATED"))?;
        hasher.update(&buffer[..take]);
        remaining -= take as u64;
    }
    Ok(hex_digest(<[u8; 32]>::from(hasher.finalize())))
}

fn read_at<const N: usize, R: Read + Seek>(reader: &mut R, offset: u64) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    reader
        .seek(SeekFrom::Start(offset))
        .and_then(|_| reader.read_exact(&mut bytes))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    Ok(bytes)
}

fn read_hashed<const N: usize, R: Read>(reader: &mut R, hasher: &mut Sha256) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| PackageError::code("ZIP_CENTRAL_HEADER_TRUNCATED"))?;
    hasher.update(bytes);
    Ok(bytes)
}

fn read_hashed_vec<R: Read>(reader: &mut R, len: usize, hasher: &mut Sha256) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| PackageError::code("ZIP_CENTRAL_HEADER_TRUNCATED"))?;
    hasher.update(&bytes);
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes).into())
}

fn hex_digest(bytes: [u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("String write cannot fail");
    }
    output
}

fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from(le_u32(&bytes[0..4])) | u64::from(le_u32(&bytes[4..8])) << 32
}

#[cfg(test)]
mod validation_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn sample_zip() -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file(
                    "mimetype",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer
                .write_all(b"application/vnd.oasis.opendocument.text")
                .unwrap();
            writer
                .start_file(
                    "content.xml",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(b"<document/>").unwrap();
            writer.set_raw_comment(Box::from(&b"comment"[..])).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn reads_raw_payload_and_container_fields() {
        let bytes = sample_zip();
        let report = read_raw_zip(&mut Cursor::new(bytes.clone())).unwrap();
        assert_eq!(report.source_bytes, bytes.len() as u64);
        assert_eq!(report.entry_count, 2);
        assert_eq!(report.entries[0].name, "mimetype");
        assert_eq!(report.entries[0].local_order, 0);
        assert_eq!(report.entries[0].compression_method, 0);
        assert_eq!(report.entries[1].compression_method, 8);
        assert_eq!(report.archive_comment_bytes, 7);
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.raw_payload_sha256.len() == 64)
        );
    }

    #[test]
    fn rejects_multi_disk_marker() {
        let mut bytes = sample_zip();
        let eocd = bytes.len() - 22 - 7;
        bytes[eocd + 4] = 1;
        assert_eq!(
            read_raw_zip(&mut Cursor::new(bytes))
                .unwrap_err()
                .to_string(),
            "ZIP_MULTI_DISK_UNSUPPORTED"
        );
    }

    #[test]
    fn rejects_trailing_junk() {
        let mut bytes = sample_zip();
        bytes.push(0);
        assert_eq!(
            read_raw_zip(&mut Cursor::new(bytes))
                .unwrap_err()
                .to_string(),
            "ZIP_EOCD_MISSING"
        );
    }

    #[test]
    fn rejects_central_local_method_mismatch() {
        let mut bytes = sample_zip();
        bytes[8] = 8;
        assert_eq!(
            read_raw_zip(&mut Cursor::new(bytes))
                .unwrap_err()
                .to_string(),
            "ZIP_LOCAL_CENTRAL_MISMATCH"
        );
    }
}
