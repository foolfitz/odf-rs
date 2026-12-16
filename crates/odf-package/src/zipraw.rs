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
const ZIP64_EXTRA_ID: u16 = 0x0001;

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

#[derive(Debug)]
struct Eocd {
    offset: u64,
    entries: u16,
    central_size: u32,
    central_offset: u32,
    comment: Vec<u8>,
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
    control.check()?;
    let source_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let eocd = read_eocd(reader, source_bytes)?;
    let central_offset = u64::from(eocd.central_offset);
    let central_bytes = u64::from(eocd.central_size);
    if central_offset
        .checked_add(central_bytes)
        .is_none_or(|end| end != eocd.offset)
    {
        return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
    }

    let (central_entries, central_sha) =
        read_central_entries(reader, &eocd, source_bytes, control)?;
    let entries = read_local_entries(reader, central_entries, central_offset, control)?;

    Ok(RawZipReport {
        source_bytes,
        entry_count: u64::from(eocd.entries),
        central_directory_offset: central_offset,
        central_directory_bytes: central_bytes,
        central_directory_sha256: central_sha,
        archive_comment_sha256: sha256(&eocd.comment),
        archive_comment_bytes: eocd.comment.len() as u64,
        entries,
    })
}

fn read_eocd<R: Read + Seek>(reader: &mut R, source_bytes: u64) -> Result<Eocd> {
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

    let mut chosen = None;
    for pos in (0..=tail_len - 22).rev() {
        if le_u32(&tail[pos..pos + 4]) != EOCD_SIGNATURE {
            continue;
        }
        let comment_len = usize::from(le_u16(&tail[pos + 20..pos + 22]));
        if pos + 22 + comment_len == tail_len {
            chosen = Some(pos);
            break;
        }
    }
    let pos = chosen.ok_or_else(|| PackageError::code("ZIP_EOCD_MISSING"))?;
    let disk = le_u16(&tail[pos + 4..pos + 6]);
    let central_disk = le_u16(&tail[pos + 6..pos + 8]);
    let disk_entries = le_u16(&tail[pos + 8..pos + 10]);
    let entries = le_u16(&tail[pos + 10..pos + 12]);
    let central_size = le_u32(&tail[pos + 12..pos + 16]);
    let central_offset = le_u32(&tail[pos + 16..pos + 20]);
    if disk != 0 || central_disk != 0 || disk_entries != entries {
        return Err(PackageError::code("ZIP_MULTI_DISK_UNSUPPORTED"));
    }
    if entries == u16::MAX || central_size == u32::MAX || central_offset == u32::MAX {
        return Err(PackageError::code("ZIP64_UNSUPPORTED"));
    }

    Ok(Eocd {
        offset: source_bytes - tail_len as u64 + pos as u64,
        entries,
        central_size,
        central_offset,
        comment: tail[pos + 22..].to_vec(),
    })
}

fn read_central_entries<R: Read + Seek>(
    reader: &mut R,
    eocd: &Eocd,
    source_bytes: u64,
    control: &ExecutionControl,
) -> Result<(Vec<CentralEntry>, String)> {
    let central_offset = u64::from(eocd.central_offset);
    let central_size = u64::from(eocd.central_size);
    if central_offset > source_bytes || central_size > source_bytes - central_offset {
        return Err(PackageError::code("ZIP_CENTRAL_DIRECTORY_BOUNDARY"));
    }
    reader
        .seek(SeekFrom::Start(central_offset))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;

    let mut entries = Vec::with_capacity(usize::from(eocd.entries));
    let mut central_hasher = Sha256::new();
    let mut consumed = 0u64;
    let mut offsets = BTreeSet::new();
    for central_index in 0..u64::from(eocd.entries) {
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
        let compressed_bytes = u64::from(le_u32(&fixed[20..24]));
        let uncompressed_bytes = u64::from(le_u32(&fixed[24..28]));
        let name_len = usize::from(le_u16(&fixed[28..30]));
        let extra_len = usize::from(le_u16(&fixed[30..32]));
        let comment_len = usize::from(le_u16(&fixed[32..34]));
        let disk_start = le_u16(&fixed[34..36]);
        let internal_attributes = le_u16(&fixed[36..38]);
        let external_attributes = le_u32(&fixed[38..42]);
        let local_header_offset = u64::from(le_u32(&fixed[42..46]));
        if disk_start != 0 {
            return Err(PackageError::code("ZIP_MULTI_DISK_UNSUPPORTED"));
        }
        if compressed_bytes == u64::from(u32::MAX)
            || uncompressed_bytes == u64::from(u32::MAX)
            || local_header_offset == u64::from(u32::MAX)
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
        validate_extra(extra)?;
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
) -> Result<Vec<RawEntry>> {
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
        let local_compressed = u64::from(le_u32(&fixed[18..22]));
        let local_uncompressed = u64::from(le_u32(&fixed[22..26]));
        let name_len = usize::from(le_u16(&fixed[26..28]));
        let extra_len = usize::from(le_u16(&fixed[28..30]));
        if local_version_needed != entry.version_needed
            || flags != entry.flags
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
        validate_extra(local_extra)?;
        let has_descriptor = flags & 0x0008 != 0;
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
        let descriptor = if has_descriptor {
            read_descriptor(reader, data_end, descriptor_bytes, &entry)?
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
    Ok(output)
}

fn read_descriptor<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    entry: &CentralEntry,
) -> Result<Option<String>> {
    if !matches!(len, 12 | 16) {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_DATA_DESCRIPTOR_INVALID").part(&entry.name),
        ));
    }
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|_| PackageError::code("ZIP_IO_ERROR"))?;
    let mut bytes = vec![0u8; len as usize];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| PackageError::code("ZIP_DATA_DESCRIPTOR_INVALID"))?;
    let value = if len == 16 {
        if le_u32(&bytes[0..4]) != DATA_DESCRIPTOR_SIGNATURE {
            return Err(PackageError::new(
                Diagnostic::error("ZIP_DATA_DESCRIPTOR_INVALID").part(&entry.name),
            ));
        }
        &bytes[4..]
    } else {
        &bytes[..]
    };
    if le_u32(&value[0..4]) != entry.crc32
        || u64::from(le_u32(&value[4..8])) != entry.compressed_bytes
        || u64::from(le_u32(&value[8..12])) != entry.uncompressed_bytes
    {
        return Err(PackageError::new(
            Diagnostic::error("ZIP_DATA_DESCRIPTOR_MISMATCH").part(&entry.name),
        ));
    }
    Ok(Some(sha256(&bytes)))
}

fn validate_extra(extra: &[u8]) -> Result<()> {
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
            return Err(PackageError::code("ZIP64_UNSUPPORTED"));
        }
        pos += len;
    }
    Ok(())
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
