//! The disposition table: what the conformance report does with each core
//! code.
//!
//! Every error the read-side pieces return (the raw ZIP reader, entry
//! reading, the XML preflight, the manifest reader, the foreign-content
//! filter and the RELAX NG adapter) is classified here and nowhere else. The
//! report's own checks emit the codes listed here too. A code this table does
//! not know stops validation (row 4): a new code must never turn into a
//! verdict by default.
//!
//! The rows are those of the disposition table the report implements.

/// What a code does to the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Validation stops. The report is undetermined and carries this one
    /// diagnostic.
    Stop {
        /// Whether the report is undetermined because the package is not an
        /// ODF package (row 10) rather than for any other reason.
        not_odf: bool,
    },
    /// An error. The part it is about is not schema-validated; the other
    /// parts are.
    ErrorPartNotValidated,
    /// An error. Nothing else changes; the part it is about, if any, is
    /// still schema-validated.
    Error,
    /// An error from ODF 1.2 on. For ODF 1.1 a warning, or nothing at all
    /// when `older` is `None`.
    ErrorFrom1_2 {
        /// What ODF 1.1 gets instead.
        older: Option<OlderSeverity>,
    },
    /// A warning. Nothing else changes.
    Warning,
}

/// What a version-dependent row reports before ODF 1.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OlderSeverity {
    /// A warning.
    Warning,
}

/// One row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disposition {
    /// The row number in the disposition table.
    pub row: u8,
    /// What the code does.
    pub action: Action,
    /// The fixed message diagnostics with this code carry.
    pub message: &'static str,
}

const fn stop(row: u8, message: &'static str) -> Disposition {
    Disposition {
        row,
        action: Action::Stop { not_odf: false },
        message,
    }
}

const fn error(row: u8, message: &'static str) -> Disposition {
    Disposition {
        row,
        action: Action::Error,
        message,
    }
}

const fn error_from_1_2(
    row: u8,
    older: Option<OlderSeverity>,
    message: &'static str,
) -> Disposition {
    Disposition {
        row,
        action: Action::ErrorFrom1_2 { older },
        message,
    }
}

const fn warning(row: u8, message: &'static str) -> Disposition {
    Disposition {
        row,
        action: Action::Warning,
        message,
    }
}

const ZIP_UNREADABLE: &str = "The package cannot be read as a ZIP archive";
const RESOURCE_STOP: &str =
    "Validation stopped at a fixed resource limit, the deadline, or a cancellation";
const TOOL_FAILURE: &str = "The validator could not produce a trustworthy verdict";
const UNREAD_XML: &str = "The XML part uses a construct this validator does not read: a DTD, an undeclared entity, \
     XInclude, or an encoding other than UTF-8 and ASCII";
const NOT_WELL_FORMED: &str = "The XML part is not well-formed or not namespace-well-formed";
const MANIFEST_UNREADABLE: &str = "META-INF/manifest.xml cannot be read as a manifest";

/// The disposition of `code`. A code the table does not know gets row 4:
/// validation stops.
#[must_use]
pub fn disposition(code: &str) -> Disposition {
    match code {
        // Row 1: the package cannot be read.
        "ZIP_IO_ERROR"
        | "ZIP_EOCD_MISSING"
        | "ZIP_MULTI_DISK_UNSUPPORTED"
        | "ZIP64_UNSUPPORTED"
        | "ZIP64_RECORD_INVALID"
        | "ZIP_CENTRAL_DIRECTORY_BOUNDARY"
        | "ZIP_CENTRAL_HEADER_INVALID"
        | "ZIP_CENTRAL_HEADER_TRUNCATED"
        | "ZIP_EXTRA_FIELD_INVALID"
        | "ZIP_ENTRY_NAME_NOT_UTF8"
        | "ZIP_ENTRY_ENCODING_AMBIGUOUS"
        | "ZIP_LOCAL_HEADER_ALIAS"
        | "ZIP_PREFIX_UNSUPPORTED"
        | "ZIP_LOCAL_HEADER_TRUNCATED"
        | "ZIP_LOCAL_HEADER_INVALID"
        | "ZIP_LOCAL_CENTRAL_MISMATCH"
        | "ZIP_LOCAL_CENTRAL_NAME_MISMATCH"
        | "ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH"
        | "ZIP_LOCAL_DESCRIPTOR_CRC_MISMATCH"
        | "ZIP_ENTRY_BOUNDARY"
        | "ZIP_ENTRY_OVERLAP"
        | "ZIP_UNCLASSIFIED_LOCAL_GAP"
        | "ZIP_DATA_DESCRIPTOR_INVALID"
        | "ZIP_DATA_DESCRIPTOR_MISMATCH"
        | "ZIP_ENTRY_TRUNCATED"
        | "ZIP_DECODER_REJECTED"
        | "ZIP_DECODER_ENTRY_COUNT_MISMATCH"
        | "ZIP_DECODER_ENTRY_ERROR"
        | "ZIP_DECODER_METADATA_MISMATCH"
        | "ZIP_ENTRY_DECOMPRESSION_OR_CRC_ERROR"
        | "ZIP_ENTRY_READ_FAILED"
        | "ODF_MANIFEST_ENTRY_READ_ERROR"
        | "ENTRY_ACTUAL_SIZE_MISMATCH"
        | "SOURCE_IO_ERROR"
        | "SOURCE_CHANGED_DURING_INSPECTION"
        | "SOURCE_SIZE_OVERFLOW" => stop(1, ZIP_UNREADABLE),

        // Row 2: resource limits, cancellation, the deadline.
        "CANCELLED"
        | "DEADLINE_EXCEEDED"
        | "ODF_MANIFEST_EVENT_OVERFLOW"
        | "ODF_MANIFEST_DEPTH_EXCEEDED"
        | "LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED"
        | "XML_LIMIT_DEPTH"
        | "XML_LIMIT_NAME_BYTES"
        | "XML_LIMIT_ATTRIBUTES"
        | "XML_LIMIT_NAMESPACES"
        | "LIMIT_SOURCE_SIZE_EXCEEDED"
        | "LIMIT_ENTRY_COUNT_EXCEEDED"
        | "LIMIT_ENTRY_SIZE_EXCEEDED"
        | "LIMIT_TOTAL_SIZE_EXCEEDED"
        | "LIMIT_COMPRESSION_RATIO_EXCEEDED"
        | "TOTAL_UNCOMPRESSED_SIZE_OVERFLOW"
        | "ENTRY_SIZE_OVERFLOW" => stop(2, RESOURCE_STOP),

        // Row 3: the validator itself failed. ODF_XML_MALFORMED is the RELAX
        // NG adapter's: its parser rejected a part the preflight accepted.
        "XML_TREE_PARSE_FAILED"
        | "XML_SERIALIZE_FAILED"
        | "ODF_XML_MALFORMED"
        | "ODF_SCHEMA_ASSET_MISSING"
        | "ODF_SCHEMA_HASH_MISMATCH"
        | "ODF_VALIDATOR_FAILURE"
        | "VALIDATOR_PANIC" => stop(3, TOOL_FAILURE),

        // Row 5: an entry name the ODF Toolkit validator refuses to load.
        "ZIP_ENTRY_PATH_INVALID" => stop(5, "A ZIP entry name is not a safe relative path"),
        "ZIP_ENTRY_EXACT_DUPLICATE" => stop(5, "Two ZIP entries have the same name"),

        // Row 6: XML the preflight does not read.
        "XML_ENCODING_UNSUPPORTED"
        | "XML_DTD_FORBIDDEN"
        | "XML_EXTERNAL_INPUT_FORBIDDEN"
        | "ODF_MANIFEST_DOCTYPE_FORBIDDEN"
        | "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN" => stop(6, UNREAD_XML),
        "XML_NAMESPACE_REFERENCE_UNSUPPORTED" => stop(
            6,
            "A namespace declaration in the XML part holds a character or entity reference, \
             which this validator does not read",
        ),

        // Row 7: a declared version without a schema, and no forced version.
        "ODF_VERSION_UNSUPPORTED" => stop(
            7,
            "The declared ODF version is not 1.0, 1.1, 1.2, 1.3 or 1.4, and no version was forced",
        ),

        // Row 8: encryption, on a ZIP entry or in the manifest.
        "UNSUPPORTED_ENCRYPTED_ENTRY" => stop(8, "A ZIP entry is encrypted"),
        "UNSUPPORTED_ENCRYPTED_PACKAGE" => stop(8, "The manifest declares encrypted content"),

        // Row 9: a part that must be read cannot be. Row 17 reports the same
        // code, as an error, for an entry the report does not read.
        "ZIP_COMPRESSION_UNSUPPORTED" => {
            stop(9, "A part that must be read is neither stored nor deflated")
        }

        // Row 10.
        "ODF_MIMETYPE_NOT_ODF" => Disposition {
            row: 10,
            action: Action::Stop { not_odf: true },
            message: "The package media type is not an ODF media type",
        },

        // Row 11: a part that is not well-formed is not schema-validated.
        "XML_MALFORMED"
        | "XML_ILLEGAL_QNAME"
        | "XML_ILLEGAL_CHARACTER"
        | "XML_UNBOUND_PREFIX"
        | "XML_DUPLICATE_EXPANDED_ATTRIBUTE" => Disposition {
            row: 11,
            action: Action::ErrorPartNotValidated,
            message: NOT_WELL_FORMED,
        },

        // Row 12: the manifest reader rejected the manifest.
        "ODF_MANIFEST_XML_INVALID"
        | "ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"
        | "ODF_MANIFEST_MULTIPLE_ROOTS"
        | "ODF_MANIFEST_ROOT_INVALID"
        | "ODF_MANIFEST_ATTRIBUTE_INVALID" => Disposition {
            row: 12,
            action: Action::ErrorPartNotValidated,
            message: MANIFEST_UNREADABLE,
        },

        // Row 13: the manifest is still schema-validated.
        "ODF_MANIFEST_FULL_PATH_MISSING" => {
            error(13, "A manifest file entry has no manifest:full-path")
        }
        "ODF_MANIFEST_MEDIA_TYPE_MISSING" => {
            error(13, "A manifest file entry has no manifest:media-type")
        }

        // Row 14.
        "ODF_DUPLICATE_ID" => error(14, "An ID value occurs more than once in this XML part"),
        "ODF_SCHEMA_INVALID" => error(
            14,
            "Element or value is not allowed by the selected ODF schema",
        ),

        // Rows 15 to 22: errors of the report's own checks.
        "ODF_ROOT_ELEMENT_INVALID" => {
            error(15, "The root element is not the one this part requires")
        }
        "ODF_DOCUMENT_PARTS_ABSENT" => error(
            16,
            "The package contains neither content.xml nor styles.xml",
        ),
        "ODF_MANIFEST_ENTRY_COUNT_INVALID" => {
            error(18, "The package contains no META-INF/manifest.xml")
        }
        "ODF_MIMETYPE_NOT_STORED" => error(19, "The mimetype entry is compressed"),
        "ODF_MIMETYPE_EXTRA_FIELD" => error(19, "The mimetype entry has an extra field"),
        "ODF_MANIFEST_ROOT_MEDIA_TYPE_MISMATCH" => error(
            20,
            "The mimetype differs from the media type the manifest gives for /",
        ),
        "ODF_MANIFEST_ROOT_COUNT_INVALID" => error(
            21,
            "The package has a mimetype entry, but the manifest has no entry for /",
        ),
        "ODF_MANIFEST_RESOURCE_MISSING" => {
            error(22, "The manifest lists a file that is not in the package")
        }
        "ODF_MANIFEST_LISTS_PACKAGE_FILE" => error(
            23,
            "The manifest lists the mimetype file or META-INF/manifest.xml",
        ),

        // Rows 24 to 26: version-dependent.
        "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED" => error_from_1_2(
            24,
            Some(OlderSeverity::Warning),
            "A file in the package is not listed in the manifest",
        ),
        "ODF_MIMETYPE_ENTRY_COUNT_INVALID" => error_from_1_2(
            25,
            Some(OlderSeverity::Warning),
            "The package has no mimetype entry",
        ),
        "ODF_MIMETYPE_NOT_FIRST" => error_from_1_2(
            25,
            Some(OlderSeverity::Warning),
            "The mimetype entry is not the first entry of the package",
        ),
        "ODF_MANIFEST_DUPLICATE_PATH" => error_from_1_2(
            26,
            None,
            "The manifest has more than one entry for the same file",
        ),

        // Rows 28 and 31: a part the report neither reads nor rejects; the
        // cause says which (MATHML or SIGNATURE).
        "ODF_PART_NOT_VALIDATED" => warning(
            28,
            "The part is not validated: this validator has no schema for it",
        ),

        // Row 4: anything else.
        _ => stop(4, "The validator met a condition it does not classify"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_4_an_unknown_code_stops_validation() {
        for code in ["NO_SUCH_CODE", "", "XML_LIMIT_SOMETHING_NEW", "LIMIT_NEW"] {
            let disposition = disposition(code);
            assert_eq!(disposition.row, 4, "{code}");
            assert_eq!(
                disposition.action,
                Action::Stop { not_odf: false },
                "{code}"
            );
        }
    }

    #[test]
    fn only_row_10_is_not_odf() {
        assert_eq!(
            disposition("ODF_MIMETYPE_NOT_ODF").action,
            Action::Stop { not_odf: true }
        );
        assert_eq!(
            disposition("ZIP_EOCD_MISSING").action,
            Action::Stop { not_odf: false }
        );
    }
}
