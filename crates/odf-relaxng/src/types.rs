use serde::{Deserialize, Serialize};

/// Adapter 支援的 ODF 版本白名單。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OdfVersion {
    /// ODF 1.1（ADR-0090：跟進 odfvalidator，缺席之 `office:version` 亦路由至此）。
    #[serde(rename = "1.1")]
    V1_1,
    /// ODF 1.2。
    #[serde(rename = "1.2")]
    V1_2,
    /// ODF 1.3。
    #[serde(rename = "1.3")]
    V1_3,
    /// ODF 1.4。
    #[serde(rename = "1.4")]
    V1_4,
}

impl OdfVersion {
    /// 受理版本全集（ADR-0090 §2.2：版本字串的唯一手寫處是本 enum 的 serde rename，
    /// 本常數是其枚舉器；其餘表面由此導出或以測試綁定）。以下方測試與 enum 文本封閉。
    pub const ALL: &'static [Self] = &[Self::V1_1, Self::V1_2, Self::V1_3, Self::V1_4];

    /// 回傳 lock 使用的版本字串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_1 => "1.1",
            Self::V1_2 => "1.2",
            Self::V1_3 => "1.3",
            Self::V1_4 => "1.4",
        }
    }
}

/// ODF schema 在 validation pipeline 中的角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SchemaRole {
    /// `content.xml`、`styles.xml`、`meta.xml` 與 `settings.xml` 使用的主 schema。
    Document,
    /// `META-INF/manifest.xml` 使用的 manifest schema。
    Manifest,
}

impl SchemaRole {
    /// 回傳 lock 使用的角色字串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Manifest => "manifest",
        }
    }
}

/// Phase 3 首輪允許進入 RELAX NG adapter 的固定 XML part。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum XmlPart {
    /// `content.xml`。
    Content,
    /// `styles.xml`。
    Styles,
    /// `meta.xml`。
    Meta,
    /// `settings.xml`。
    Settings,
    /// `META-INF/manifest.xml`。
    Manifest,
}

impl XmlPart {
    /// 回傳 repository-independent ODF part name。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Content => "content.xml",
            Self::Styles => "styles.xml",
            Self::Meta => "meta.xml",
            Self::Settings => "settings.xml",
            Self::Manifest => "META-INF/manifest.xml",
        }
    }

    /// 回傳此 part 使用的 schema 角色。
    #[must_use]
    pub const fn schema_role(self) -> SchemaRole {
        match self {
            Self::Content | Self::Styles | Self::Meta | Self::Settings => SchemaRole::Document,
            Self::Manifest => SchemaRole::Manifest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 版本與角色序列化符合lock字串() {
        assert_eq!(
            serde_json::to_string(&OdfVersion::V1_3).unwrap(),
            r#""1.3""#
        );
        assert_eq!(
            serde_json::to_string(&SchemaRole::Manifest).unwrap(),
            r#""manifest""#
        );
        assert_eq!(XmlPart::Manifest.schema_role(), SchemaRole::Manifest);
        assert_eq!(XmlPart::Content.as_str(), "content.xml");
    }
}

#[cfg(test)]
mod adr0090_prototype {
    // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認，含大寫 ASCII，故不改名。
    #![allow(non_snake_case)]
    use super::*;
    use std::collections::BTreeSet;

    /// `ALL` is closed to the enum's own text: variant count == rename count == |ALL|, the rename
    /// strings equal ALL's `as_str` set, and each rename string deserialises to a variant with
    /// that `as_str`. Adding a variant without adding it to ALL turns this red.
    #[test]
    fn adr0090_ALL與enum文本封閉() {
        const SRC: &str = include_str!("types.rs");
        let start = SRC.find("pub enum OdfVersion {").unwrap();
        let body = &SRC[start..];
        let body = &body[..body.find("\n}").unwrap()];
        let renames: Vec<&str> = body
            .lines()
            .filter_map(|l| l.trim().strip_prefix("#[serde(rename = \""))
            .map(|r| r.trim_end_matches("\")]"))
            .collect();
        let variants = body
            .lines()
            .filter(|l| { let t = l.trim(); t.starts_with('V') && t.ends_with(',') })
            .count();
        assert_eq!(renames.len(), variants, "every variant carries a serde rename");
        assert_eq!(OdfVersion::ALL.len(), variants, "ALL lists every variant");
        let from_all: BTreeSet<&str> = OdfVersion::ALL.iter().map(|v| v.as_str()).collect();
        let from_text: BTreeSet<&str> = renames.iter().copied().collect();
        assert_eq!(from_all, from_text);
        for r in &renames {
            let v: OdfVersion = serde_json::from_value(serde_json::Value::String((*r).to_owned())).unwrap();
            assert_eq!(v.as_str(), *r);
        }
    }
}
