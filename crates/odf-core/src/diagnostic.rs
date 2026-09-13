use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// 可供 CLI 與證據腳本穩定判讀、且不洩漏 host path 或文件內容的診斷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed: Option<u64>,
    /// 定位資訊，附加於公開 `cause` 之後（ADR-0035 §2.5.1）。
    ///
    /// 只放**詞彙**（例如 `text:list@text:style-name`），**不得**放文件內容、
    /// 樣式名或任何使用者資料——`cause` 會出現在協定輸出。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Error,
    Warning,
}

impl Diagnostic {
    #[must_use]
    pub fn error(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            part: None,
            limit: None,
            actual: None,
            allowed: None,
            detail: None,
        }
    }

    /// 附上定位資訊。見 [`Diagnostic::detail`] 的內容限制。
    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn part(mut self, part: impl Into<String>) -> Self {
        self.part = Some(part.into());
        self
    }

    #[must_use]
    pub fn boundary(mut self, limit: impl Into<String>, actual: u64, allowed: u64) -> Self {
        self.limit = Some(limit.into());
        self.actual = Some(actual);
        self.allowed = Some(allowed);
        self
    }
}

/// 對外只顯示穩定診斷；底層錯誤不得把絕對路徑或內容串入訊息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageError {
    diagnostic: Diagnostic,
}

impl PackageError {
    #[must_use]
    pub fn new(diagnostic: Diagnostic) -> Self {
        Self { diagnostic }
    }

    #[must_use]
    pub fn code(code: impl Into<String>) -> Self {
        Self::new(Diagnostic::error(code))
    }

    #[must_use]
    pub fn diagnostic(&self) -> &Diagnostic {
        &self.diagnostic
    }

    #[must_use]
    pub fn into_diagnostic(self) -> Diagnostic {
        self.diagnostic
    }
}

impl Display for PackageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.diagnostic.code)
    }
}

impl std::error::Error for PackageError {}

impl From<Diagnostic> for PackageError {
    fn from(value: Diagnostic) -> Self {
        Self::new(value)
    }
}

pub type Result<T> = std::result::Result<T, PackageError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_json不含空欄位() {
        let json = serde_json::to_value(Diagnostic::error("INVALID_PATH")).unwrap();
        assert_eq!(json["code"], "INVALID_PATH");
        assert_eq!(json["severity"], "ERROR");
        assert!(json.get("part").is_none());
    }

    #[test]
    fn display只輸出穩定代碼() {
        let error = PackageError::new(Diagnostic::error("LIMIT_EXCEEDED").part("content.xml"));
        assert_eq!(error.to_string(), "LIMIT_EXCEEDED");
    }
}
