use crate::diagnostic::{Diagnostic, PackageError, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// `experimental-default-v1` limit profile; these values are fixed by
/// specification, not derived at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_source_bytes: u64,
    pub max_entries: u64,
    pub max_entry_uncompressed_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_xml_depth: u64,
    pub max_xml_attributes_per_element: u64,
    pub max_xml_name_bytes: u64,
    pub max_request_bytes: u64,
    pub max_stdout_bytes: u64,
    pub deadline: Duration,
    /// The best-effort verification verdict for `repair` (`verdict_of`)
    /// does **not start the validation engine** when the total
    /// uncompressed bytes of the XML part under test exceeds this value,
    /// and returns `undetermined` directly instead. This only constrains
    /// the reporting path; the `validate` action and postconditions do
    /// not go through this value.
    pub verdict_attempt_max_xml_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 256 * 1024 * 1024,
            max_entries: 10_000,
            max_entry_uncompressed_bytes: 256 * 1024 * 1024,
            max_total_uncompressed_bytes: 1024 * 1024 * 1024,
            // 1000:1. The actual bound on decompressed volume is enforced
            // by an absolute cap on streamed byte counts, independent of
            // this value; this value is only a heuristic for early
            // rejection. 100 produced false positives on legitimate
            // vector graphics.
            max_compression_ratio: 1000,
            max_xml_depth: 256,
            max_xml_attributes_per_element: 1_024,
            max_xml_name_bytes: 1_024,
            max_request_bytes: 1024 * 1024,
            max_stdout_bytes: 4 * 1024 * 1024,
            deadline: Duration::from_secs(60),
            // 512 KiB. A conservative point within the corpus gap of
            // 332,018 to 1,836,225 bytes (a 5.5x margin); changing this
            // value requires a deliberate, reviewed re-calibration.
            verdict_attempt_max_xml_bytes: 512 * 1024,
        }
    }
}

/// Classification of resource/control core codes. **This is the single
/// canonical classification in the repo — do not duplicate it.**
///
/// Each of these core codes already has a registered, accurate public
/// code at the protocol level, but the equivalent classification used to
/// be duplicated across three call sites (`validation.rs::resource_cause()`,
/// `engine.rs::core_failure()`, and `engine.rs::operation_failure()`).
/// This kind of drift has happened before on the diagnostic side, and was
/// only caught by manual review both times; scattered predicates are the
/// next host for the same disease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceCondition {
    /// Cancelled via an external flag. Protocol-level `RESOURCE_CANCELLED`
    /// — the **only** code with `retryable: true`.
    Cancelled,
    /// Exceeded a fixed deadline. Protocol-level
    /// `RESOURCE_DEADLINE_EXCEEDED`.
    DeadlineExceeded,
    /// Hit a fixed resource boundary (`LIMIT_*` / `XML_LIMIT_*`).
    /// Protocol-level `RESOURCE_VALIDATION_LIMIT`; the specific boundary
    /// is carried in `diagnostics[].cause`, and the public code
    /// deliberately does not distinguish which layer raised it.
    Limit,
}

/// Whether a core code is a resource/control code, and if so, which kind.
///
/// The argument is the **core code**, not the `cause`: `cause` may take
/// the form `<core code>:<location>`, so callers must split on the
/// **first** `:` to extract the core code before calling this function.
#[must_use]
pub fn classify_resource_code(code: &str) -> Option<ResourceCondition> {
    match code {
        "CANCELLED" => Some(ResourceCondition::Cancelled),
        "DEADLINE_EXCEEDED" => Some(ResourceCondition::DeadlineExceeded),
        _ if code.starts_with("LIMIT_") || code.starts_with("XML_LIMIT_") => {
            Some(ResourceCondition::Limit)
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionControl {
    started: Instant,
    deadline: Duration,
    cancelled: Arc<AtomicBool>,
}

impl ExecutionControl {
    #[must_use]
    pub fn new(deadline: Duration) -> Self {
        Self {
            started: Instant::now(),
            deadline,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub fn for_limits(limits: &ResourceLimits) -> Self {
        Self::new(limits.deadline)
    }

    #[must_use]
    pub fn cancellation_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub fn check(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(PackageError::code("CANCELLED"));
        }
        if self.started.elapsed() >= self.deadline {
            return Err(PackageError::new(
                Diagnostic::error("DEADLINE_EXCEEDED").boundary(
                    "deadlineMillis",
                    self.started.elapsed().as_millis() as u64,
                    self.deadline.as_millis() as u64,
                ),
            ));
        }
        Ok(())
    }
}

impl Default for ExecutionControl {
    fn default() -> Self {
        Self::for_limits(&ResourceLimits::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_values_are_pinned() {
        let limits = ResourceLimits::default();
        assert_eq!(limits.max_source_bytes, 268_435_456);
        assert_eq!(limits.max_entries, 10_000);
        assert_eq!(limits.max_entry_uncompressed_bytes, 268_435_456);
        assert_eq!(limits.max_total_uncompressed_bytes, 1_073_741_824);
        // 100 -> 1000. This assertion guards against the limit profile
        // silently drifting; changing it requires a deliberate, reviewed
        // change. The `experimental-default-v1` identifier itself stays
        // unchanged.
        assert_eq!(limits.max_compression_ratio, 1000);
        assert_eq!(limits.max_xml_depth, 256);
        assert_eq!(limits.max_xml_attributes_per_element, 1_024);
        assert_eq!(limits.max_xml_name_bytes, 1_024);
        assert_eq!(limits.max_request_bytes, 1_048_576);
        assert_eq!(limits.max_stdout_bytes, 4_194_304);
        assert_eq!(limits.deadline, Duration::from_secs(60));
        // Verdict-attempt threshold. As above, changing this requires a
        // deliberate, reviewed change.
        assert_eq!(limits.verdict_attempt_max_xml_bytes, 524_288);
        println!(
            "P3_RESOURCE_PROFILE_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "profile": "experimental-default-v1",
                "maxSourceBytes": limits.max_source_bytes,
                "maxEntries": limits.max_entries,
                "maxEntryUncompressedBytes": limits.max_entry_uncompressed_bytes,
                "maxTotalUncompressedBytes": limits.max_total_uncompressed_bytes,
                "maxCompressionRatio": limits.max_compression_ratio,
                "maxXmlDepth": limits.max_xml_depth,
                "maxXmlAttributesPerElement": limits.max_xml_attributes_per_element,
                "maxXmlNameBytes": limits.max_xml_name_bytes,
                "maxRequestBytes": limits.max_request_bytes,
                "maxStdoutBytes": limits.max_stdout_bytes,
                "deadlineSeconds": limits.deadline.as_secs(),
                "verdictAttemptMaxXmlBytes": limits.verdict_attempt_max_xml_bytes,
            })
        );
    }

    #[test]
    fn cancellation_is_deterministic() {
        let control = ExecutionControl::default();
        control.cancellation_handle().store(true, Ordering::Release);
        assert_eq!(control.check().unwrap_err().to_string(), "CANCELLED");
    }

    #[test]
    fn zero_deadline_fails_immediately() {
        let control = ExecutionControl::new(Duration::ZERO);
        assert_eq!(
            control.check().unwrap_err().to_string(),
            "DEADLINE_EXCEEDED"
        );
    }

    /// The classification is the repo's single source of truth, and is a
    /// total function over the core codes that are actually emitted.
    ///
    /// The converse matters just as much: XML **format** codes and
    /// `PROJECTION_*` codes **must not** be classified here — their
    /// current public codes are already accurate, and absorbing them
    /// would make the catch-all arm swallow what it is supposed to leave
    /// for something else.
    #[test]
    fn resource_control_classification_covers_emitted_codes_without_absorbing_format_codes() {
        for (code, expected) in [
            ("CANCELLED", ResourceCondition::Cancelled),
            ("DEADLINE_EXCEEDED", ResourceCondition::DeadlineExceeded),
            ("LIMIT_ENTRY_COUNT_EXCEEDED", ResourceCondition::Limit),
            ("LIMIT_ENTRY_SIZE_EXCEEDED", ResourceCondition::Limit),
            (
                "LIMIT_TOTAL_UNCOMPRESSED_EXCEEDED",
                ResourceCondition::Limit,
            ),
            ("LIMIT_TOTAL_SIZE_EXCEEDED", ResourceCondition::Limit),
            ("LIMIT_COMPRESSION_RATIO_EXCEEDED", ResourceCondition::Limit),
            ("LIMIT_SOURCE_SIZE_EXCEEDED", ResourceCondition::Limit),
            (
                "LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED",
                ResourceCondition::Limit,
            ),
            ("LIMIT_EXCEEDED", ResourceCondition::Limit),
            ("XML_LIMIT_DEPTH", ResourceCondition::Limit),
            ("XML_LIMIT_ATTRIBUTES", ResourceCondition::Limit),
            ("XML_LIMIT_NAME_BYTES", ResourceCondition::Limit),
        ] {
            assert_eq!(
                classify_resource_code(code),
                Some(expected),
                "{code} must be classified as resource/control"
            );
        }
        for code in [
            "XML_MALFORMED",
            "XML_UNBOUND_PREFIX",
            "XML_ILLEGAL_QNAME",
            "XML_TREE_PARSE_FAILED",
            "PROJECTION_ADDRESS_UNREPRESENTABLE",
            "REPAIR_PRECONDITION_UNSUPPORTED",
            "SOURCE_IO_ERROR",
            "",
        ] {
            assert_eq!(
                classify_resource_code(code),
                None,
                "{code} is not resource/control; misclassifying it would swallow what the catch-all arm is supposed to receive"
            );
        }
    }
}
