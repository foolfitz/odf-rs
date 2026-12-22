use serde::{Deserialize, Serialize};

/// The set of ODF versions this adapter has schemas for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OdfVersion {
    /// ODF 1.0. Only the conformance report validates it; see [`Self::ALL`].
    #[serde(rename = "1.0")]
    V1_0,
    /// ODF 1.1. A document with no `office:version` attribute also routes here.
    #[serde(rename = "1.1")]
    V1_1,
    /// ODF 1.2.
    #[serde(rename = "1.2")]
    V1_2,
    /// ODF 1.3.
    #[serde(rename = "1.3")]
    V1_3,
    /// ODF 1.4.
    #[serde(rename = "1.4")]
    V1_4,
}

impl OdfVersion {
    /// The full set of versions `odf-tool` and the editing gate accept. ODF
    /// 1.0 is not one of them. The version strings are hand-written exactly
    /// once, in this enum's serde renames; this constant and
    /// [`Self::WITH_SCHEMAS`] enumerate them, and the rest of the surface is
    /// derived from the two or pinned by tests. The test below checks them
    /// closed against the enum's own source text.
    pub const ALL: &'static [Self] = &[Self::V1_1, Self::V1_2, Self::V1_3, Self::V1_4];

    /// Every version the catalog has schemas for: [`Self::ALL`] and ODF 1.0.
    pub const WITH_SCHEMAS: &'static [Self] =
        &[Self::V1_0, Self::V1_1, Self::V1_2, Self::V1_3, Self::V1_4];

    /// Returns the version string used by the lock.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_0 => "1.0",
            Self::V1_1 => "1.1",
            Self::V1_2 => "1.2",
            Self::V1_3 => "1.3",
            Self::V1_4 => "1.4",
        }
    }
}

/// The role an ODF schema plays in the validation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SchemaRole {
    /// The main schema used by `content.xml`, `styles.xml`, `meta.xml`, and `settings.xml`.
    Document,
    /// The manifest schema used by `META-INF/manifest.xml`.
    Manifest,
    /// Package signature file structure, starting with ODF 1.2.
    Dsig,
    /// W3C MathML 3, shared by all ODF versions.
    #[serde(rename = "mathml")]
    MathMl,
}

impl SchemaRole {
    /// Entry points present in the fixed catalog for this ODF version.
    pub(crate) fn for_version(version: OdfVersion) -> impl Iterator<Item = Self> {
        [Self::Document, Self::Manifest, Self::MathMl]
            .into_iter()
            .chain(
                (OdfVersion::V1_2..=OdfVersion::V1_4)
                    .contains(&version)
                    .then_some(Self::Dsig),
            )
    }

    /// Returns the role string used by the lock.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Manifest => "manifest",
            Self::MathMl => "mathml",
            Self::Dsig => "dsig",
        }
    }
}

/// The fixed set of XML parts accepted by the RELAX NG adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum XmlPart {
    /// `content.xml`.
    Content,
    /// A formula document’s MathML content.xml.
    MathMl,
    /// `styles.xml`.
    Styles,
    /// `meta.xml`.
    Meta,
    /// `settings.xml`.
    Settings,
    /// `META-INF/manifest.xml`.
    Manifest,
    /// A signature file. The caller retains its actual ZIP entry name.
    Signature,
}

impl XmlPart {
    /// Returns the repository-independent ODF part name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Content | Self::MathMl => "content.xml",
            Self::Styles => "styles.xml",
            Self::Meta => "meta.xml",
            Self::Settings => "settings.xml",
            Self::Manifest => "META-INF/manifest.xml",
            Self::Signature => "META-INF/signatures.xml",
        }
    }

    /// Returns the schema role used by this part.
    #[must_use]
    pub const fn schema_role(self) -> SchemaRole {
        match self {
            Self::Content | Self::Styles | Self::Meta | Self::Settings => SchemaRole::Document,
            Self::Manifest => SchemaRole::Manifest,
            Self::MathMl => SchemaRole::MathMl,
            Self::Signature => SchemaRole::Dsig,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_role_serialize_to_lock_strings() {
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
mod odf_version_enum_closure {
    use super::*;
    use std::collections::BTreeSet;

    /// `WITH_SCHEMAS` is closed to the enum's own text: variant count == rename count ==
    /// |WITH_SCHEMAS|, the rename strings equal its `as_str` set, and each rename string
    /// deserialises to a variant with that `as_str`. Adding a variant without adding it there
    /// turns this red. `ALL` is the same list without ODF 1.0.
    #[test]
    fn all_matches_enum_variants_and_round_trips() {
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
            .filter(|l| {
                let t = l.trim();
                t.starts_with('V') && t.ends_with(',')
            })
            .count();
        assert_eq!(
            renames.len(),
            variants,
            "every variant carries a serde rename"
        );
        assert_eq!(
            OdfVersion::WITH_SCHEMAS.len(),
            variants,
            "WITH_SCHEMAS lists every variant"
        );
        assert_eq!(OdfVersion::WITH_SCHEMAS[0], OdfVersion::V1_0);
        assert_eq!(&OdfVersion::WITH_SCHEMAS[1..], OdfVersion::ALL);
        let from_all: BTreeSet<&str> = OdfVersion::WITH_SCHEMAS
            .iter()
            .map(|v| v.as_str())
            .collect();
        let from_text: BTreeSet<&str> = renames.iter().copied().collect();
        assert_eq!(from_all, from_text);
        for r in &renames {
            let v: OdfVersion =
                serde_json::from_value(serde_json::Value::String((*r).to_owned())).unwrap();
            assert_eq!(v.as_str(), *r);
        }
    }
}
