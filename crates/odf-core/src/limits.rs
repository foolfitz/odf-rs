use crate::diagnostic::{Diagnostic, PackageError, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// `experimental-default-v1`；數值固定自 spec 02。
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
    /// ADR-0031 §2.1：`repair` 的 best-effort 驗證判定（`verdict_of`）在受驗
    /// XML part 未壓縮 bytes 總和超過此值時**不啟動引擎**，直接回
    /// `undetermined`。只約束回報路徑；`validate` action 與後置條件不經此值。
    pub verdict_attempt_max_xml_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 256 * 1024 * 1024,
            max_entries: 10_000,
            max_entry_uncompressed_bytes: 256 * 1024 * 1024,
            max_total_uncompressed_bytes: 1024 * 1024 * 1024,
            // ADR-0026：1000:1。實際解壓量的界限由串流計數的絕對上限強制，
            // 與本值無關；本值只是提早拒絕的啟發式。100 對合法向量圖偽陽性。
            max_compression_ratio: 1000,
            max_xml_depth: 256,
            max_xml_attributes_per_element: 1_024,
            max_xml_name_bytes: 1_024,
            max_request_bytes: 1024 * 1024,
            max_stdout_bytes: 4 * 1024 * 1024,
            deadline: Duration::from_secs(60),
            // ADR-0031：512 KiB。corpus 間隙 332,018 → 1,836,225（5.5 倍）內的
            // 保守落點；校準義務見該 ADR §2.1，調整需 ADR。
            verdict_attempt_max_xml_bytes: 512 * 1024,
        }
    }
}

/// 資源／控制類核心碼的分類。**ADR-0055 §3.4：全 repo 只准有這一份。**
///
/// 這幾個核心碼在協定面各有一個**已登錄且為真**的公開碼，但等價的判斷
/// 曾在三處各寫一次（`validation.rs::resource_cause()`、
/// `engine.rs::core_failure()`、`engine.rs::operation_failure()`）。
/// `spec/07` §5.1 標頭自陳同型漂移在 diagnostic 側已發生兩次、兩次都靠人讀出來；
/// 分散的謂詞是同一種病的下一個宿主。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceCondition {
    /// 外部旗標取消。協定面 `RESOURCE_CANCELLED`——`spec/07` §5.1 登錄的
    /// **唯一 `retryable: true`** 的碼。
    Cancelled,
    /// 超過固定 deadline。協定面 `RESOURCE_DEADLINE_EXCEEDED`。
    DeadlineExceeded,
    /// 觸及固定資源邊界（`LIMIT_*`／`XML_LIMIT_*`）。協定面
    /// `RESOURCE_VALIDATION_LIMIT`；具體邊界經 `diagnostics[].cause` 帶出（ADR-0027），
    /// 公開碼刻意不區分層。
    Limit,
}

/// 核心碼是否屬資源／控制類，是的話屬哪一類。
///
/// 入參是**核心碼**，不是 `cause`：`cause` 依 ADR-0035 §2.5.1 可能是
/// `<核心碼>:<定位>`，呼叫端須先以**第一個** `:` 切出核心碼再問本函式。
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
    fn profile數值固定() {
        let limits = ResourceLimits::default();
        assert_eq!(limits.max_source_bytes, 268_435_456);
        assert_eq!(limits.max_entries, 10_000);
        assert_eq!(limits.max_entry_uncompressed_bytes, 268_435_456);
        assert_eq!(limits.max_total_uncompressed_bytes, 1_073_741_824);
        // ADR-0026：100 → 1000。此 assert 是防止設定檔靜默漂移的把關，
        // 改動必須有對應的 ADR；`experimental-default-v1` 識別碼維持不變（ADR-0026 §2.2）。
        assert_eq!(limits.max_compression_ratio, 1000);
        assert_eq!(limits.max_xml_depth, 256);
        assert_eq!(limits.max_xml_attributes_per_element, 1_024);
        assert_eq!(limits.max_xml_name_bytes, 1_024);
        assert_eq!(limits.max_request_bytes, 1_048_576);
        assert_eq!(limits.max_stdout_bytes, 4_194_304);
        assert_eq!(limits.deadline, Duration::from_secs(60));
        // ADR-0031：verdict 嘗試門檻。同上，改動必須有對應的 ADR。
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
    fn cancellation是決定性的() {
        let control = ExecutionControl::default();
        control.cancellation_handle().store(true, Ordering::Release);
        assert_eq!(control.check().unwrap_err().to_string(), "CANCELLED");
    }

    #[test]
    fn 零deadline立即失敗() {
        let control = ExecutionControl::new(Duration::ZERO);
        assert_eq!(
            control.check().unwrap_err().to_string(),
            "DEADLINE_EXCEEDED"
        );
    }

    /// ADR-0055 §3.4：分類是全 repo 的單一份，且對**實際會發射的**核心碼為全函式。
    ///
    /// 反面同等重要：XML **格式**群與 `PROJECTION_*` **不得**被分類進來——
    /// 它們的現行公開碼為真（ADR-0055 §3.2），誤收會使收攏臂失去它該接的東西。
    #[test]
    fn adr0055_資源控制分類覆蓋實際發射的碼且不誤收格式群() {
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
                "{code} 必須被分類為資源／控制類"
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
                "{code} 不是資源／控制類，誤收會吃掉收攏臂該接的東西"
            );
        }
    }
}
