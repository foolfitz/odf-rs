use crate::{AdapterError, DiagnosticCode, OdfVersion, SchemaRole};
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Component, Path, PathBuf};

/// 本 executable 固定的 schema lock revision。
pub const SCHEMA_LOCK_REVISION: &str = "2026-09-02.1";
/// 本 executable 固定的 `schemas/schema-lock.json` SHA-256。
pub const SCHEMA_LOCK_SHA256: &str =
    "ff99441c133d76313ee76af2ac89f837e2a113a92c848d817c487c053f44a5e6";
const RNG_NAMESPACE: &[u8] = b"http://relaxng.org/ns/structure/1.0";

/// 不含底層 engine 型別的 schema asset identity。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAssetIdentity {
    /// Lock 中的穩定 asset ID。
    pub asset_id: String,
    /// ODF 版本。
    pub odf_version: OdfVersion,
    /// Schema 角色。
    pub role: SchemaRole,
    /// Repository-relative schema path。
    pub local_path: PathBuf,
    /// 固定 bytes。
    pub bytes: u64,
    /// 固定 SHA-256。
    pub sha256: String,
}

#[derive(Debug, Clone)]
struct SchemaAsset {
    identity: SchemaAssetIdentity,
    includes: Vec<String>,
}

/// 已驗過 lock identity、六份 asset 與 routing 完整性的固定 catalog。
#[derive(Debug, Clone)]
pub struct SchemaCatalog {
    repository_root: PathBuf,
    assets: BTreeMap<(OdfVersion, SchemaRole), SchemaAsset>,
}

impl SchemaCatalog {
    /// 從可信 repository root 的固定位置載入 catalog。
    ///
    /// # Errors
    ///
    /// Lock／asset 遺失、hash 不符、格式錯誤、路徑逃逸、routing 不完整或 schema reference 未登錄時
    /// fail closed。
    pub fn load_from_repository_root(
        repository_root: impl AsRef<Path>,
    ) -> Result<Self, AdapterError> {
        let repository_root = repository_root.as_ref();
        let lock_path = repository_root.join("schemas/schema-lock.json");
        let lock_bytes = std::fs::read(&lock_path)
            .map_err(|_| AdapterError::tool_failure(DiagnosticCode::OdfSchemaAssetMissing, None))?;
        let lock = parse_fixed_lock(&lock_bytes)?;
        let assets = validate_lock_assets(repository_root, lock)?;
        Ok(Self {
            repository_root: repository_root.to_path_buf(),
            assets,
        })
    }

    /// 回傳固定 lock revision。
    #[must_use]
    pub const fn lock_revision(&self) -> &'static str {
        SCHEMA_LOCK_REVISION
    }

    /// 回傳 `(version, role)` 對應的 asset identity。
    #[must_use]
    pub fn asset(&self, version: OdfVersion, role: SchemaRole) -> Option<&SchemaAssetIdentity> {
        self.assets
            .get(&(version, role))
            .map(|asset| &asset.identity)
    }

    /// 重新讀取並重驗指定 asset；不快取未再次驗 hash 的 schema bytes。
    ///
    /// # Errors
    ///
    /// Routing 遺失、檔案不是 regular file、bytes／hash 變動或 reference policy 不符時 fail closed。
    pub fn read_verified_asset(
        &self,
        version: OdfVersion,
        role: SchemaRole,
    ) -> Result<(SchemaAssetIdentity, String), AdapterError> {
        let asset = self.assets.get(&(version, role)).ok_or_else(|| {
            AdapterError::tool_failure(DiagnosticCode::OdfSchemaAssetMissing, None)
        })?;
        let bytes = read_and_verify_asset(&self.repository_root, asset)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            AdapterError::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                Some(&asset.identity.asset_id),
            )
        })?;
        Ok((asset.identity.clone(), text))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SchemaLock {
    schema_version: u64,
    lock_revision: String,
    generated_at: String,
    generated_by: String,
    policy: LockPolicy,
    assets: Vec<LockAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockPolicy {
    runtime_network_access: bool,
    unlisted_assets_allowed: bool,
    mathml_included: bool,
    mathml_deferral: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockAsset {
    asset_id: String,
    odf_version: OdfVersion,
    role: SchemaRole,
    source_url: String,
    retrieved_at: String,
    bytes: u64,
    sha256: String,
    license: String,
    license_text: String,
    includes: Vec<String>,
    local_path: PathBuf,
}

fn parse_fixed_lock(bytes: &[u8]) -> Result<SchemaLock, AdapterError> {
    if sha256(bytes) != SCHEMA_LOCK_SHA256 {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaHashMismatch,
            None,
        ));
    }
    let lock: SchemaLock = serde_json::from_slice(bytes)
        .map_err(|_| AdapterError::tool_failure(DiagnosticCode::OdfValidatorFailure, None))?;
    if lock.schema_version != 1
        || lock.lock_revision != SCHEMA_LOCK_REVISION
        || lock.policy.runtime_network_access
        || lock.policy.unlisted_assets_allowed
        || lock.policy.mathml_included
        || lock.policy.mathml_deferral.is_empty()
        || lock.generated_at.is_empty()
        || lock.generated_by.is_empty()
    {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            None,
        ));
    }
    Ok(lock)
}

fn validate_lock_assets(
    repository_root: &Path,
    lock: SchemaLock,
) -> Result<BTreeMap<(OdfVersion, SchemaRole), SchemaAsset>, AdapterError> {
    let mut assets = BTreeMap::new();
    for source in lock.assets {
        if source.source_url.is_empty()
            || source.retrieved_at.is_empty()
            || source.license.is_empty()
            || source.license_text.is_empty()
            || !valid_relative_schema_path(&source.local_path)
        {
            return Err(AdapterError::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                Some(&source.asset_id),
            ));
        }
        let key = (source.odf_version, source.role);
        let asset = SchemaAsset {
            identity: SchemaAssetIdentity {
                asset_id: source.asset_id,
                odf_version: source.odf_version,
                role: source.role,
                local_path: source.local_path,
                bytes: source.bytes,
                sha256: source.sha256,
            },
            includes: source.includes,
        };
        if assets.insert(key, asset).is_some() {
            return Err(AdapterError::tool_failure(
                DiagnosticCode::OdfValidatorFailure,
                None,
            ));
        }
    }
    let expected: BTreeSet<_> = OdfVersion::ALL
        .iter()
        .copied()
        .into_iter()
        .flat_map(|version| {
            [SchemaRole::Document, SchemaRole::Manifest]
                .into_iter()
                .map(move |role| (version, role))
        })
        .collect();
    if assets.keys().copied().collect::<BTreeSet<_>>() != expected {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaAssetMissing,
            None,
        ));
    }
    for asset in assets.values() {
        read_and_verify_asset(repository_root, asset)?;
    }
    Ok(assets)
}

fn read_and_verify_asset(
    repository_root: &Path,
    asset: &SchemaAsset,
) -> Result<Vec<u8>, AdapterError> {
    let path = repository_root.join(&asset.identity.local_path);
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| {
        AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaAssetMissing,
            Some(&asset.identity.asset_id),
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            Some(&asset.identity.asset_id),
        ));
    }
    let bytes = std::fs::read(&path).map_err(|_| {
        AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaAssetMissing,
            Some(&asset.identity.asset_id),
        )
    })?;
    verify_asset_bytes(asset, &bytes)?;
    Ok(bytes)
}

fn verify_asset_bytes(asset: &SchemaAsset, bytes: &[u8]) -> Result<(), AdapterError> {
    if bytes.len() as u64 != asset.identity.bytes || sha256(&bytes) != asset.identity.sha256 {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaHashMismatch,
            Some(&asset.identity.asset_id),
        ));
    }
    let references = discover_schema_references(&bytes).map_err(|()| {
        AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            Some(&asset.identity.asset_id),
        )
    })?;
    if references != asset.includes {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfValidatorFailure,
            Some(&asset.identity.asset_id),
        ));
    }
    Ok(())
}

fn valid_relative_schema_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        && path.starts_with("schemas/odf")
}

fn discover_schema_references(bytes: &[u8]) -> Result<Vec<String>, ()> {
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut reader = NsReader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut references = Vec::new();
    loop {
        match reader.read_event().map_err(|_| ())? {
            Event::Start(start) | Event::Empty(start) => {
                let (namespace, local) = reader.resolver().resolve_element(start.name());
                let is_rng = matches!(namespace, ResolveResult::Bound(value) if value.as_ref() == RNG_NAMESPACE);
                if is_rng && matches!(local.as_ref(), b"include" | b"externalRef") {
                    let mut href = None;
                    for attribute in start.attributes().with_checks(true) {
                        let attribute = attribute.map_err(|_| ())?;
                        if attribute.key.as_ref() == b"href" {
                            href = Some(
                                attribute
                                    .decoded_and_normalized_value(
                                        quick_xml::XmlVersion::Implicit1_0,
                                        reader.decoder(),
                                    )
                                    .map_err(|_| ())?
                                    .into_owned(),
                            );
                        }
                    }
                    references.push(href.ok_or(())?);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    references.sort();
    Ok(references)
}

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn 固定lock載入六份schema且routing完整() {
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        assert_eq!(catalog.lock_revision(), SCHEMA_LOCK_REVISION);
        for version in OdfVersion::ALL.iter().copied() {
            for role in [SchemaRole::Document, SchemaRole::Manifest] {
                let asset = catalog.asset(version, role).unwrap();
                assert_eq!(asset.odf_version, version);
                assert_eq!(asset.role, role);
                let (read_identity, text) = catalog.read_verified_asset(version, role).unwrap();
                assert_eq!(read_identity, *asset);
                assert_eq!(text.len() as u64, asset.bytes);
            }
        }
    }

    #[test]
    fn lock任一byte改變都failclosed() {
        let mut bytes = std::fs::read(repository_root().join("schemas/schema-lock.json")).unwrap();
        bytes.push(b' ');
        let error = parse_fixed_lock(&bytes).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            DiagnosticCode::OdfSchemaHashMismatch
        );
    }

    #[test]
    fn 遺失asset回穩定missing代碼() {
        let asset = SchemaAsset {
            identity: SchemaAssetIdentity {
                asset_id: "missing".to_owned(),
                odf_version: OdfVersion::V1_2,
                role: SchemaRole::Document,
                local_path: PathBuf::from("schemas/odf/missing.rng"),
                bytes: 1,
                sha256: "00".repeat(32),
            },
            includes: Vec::new(),
        };
        let error =
            read_and_verify_asset(Path::new("definitely-not-a-repository"), &asset).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            DiagnosticCode::OdfSchemaAssetMissing
        );
    }

    #[test]
    fn 未登錄include不會被靜默接受() {
        let schema = br#"<grammar xmlns="http://relaxng.org/ns/structure/1.0">
          <include href="missing.rng"/>
        </grammar>"#;
        assert_eq!(
            discover_schema_references(schema).unwrap(),
            vec!["missing.rng"]
        );
        let asset = SchemaAsset {
            identity: SchemaAssetIdentity {
                asset_id: "unlisted-include".to_owned(),
                odf_version: OdfVersion::V1_2,
                role: SchemaRole::Document,
                local_path: PathBuf::from("schemas/odf/unlisted.rng"),
                bytes: schema.len() as u64,
                sha256: sha256(schema),
            },
            includes: Vec::new(),
        };
        let error = verify_asset_bytes(&asset, schema).unwrap_err();
        assert_eq!(error.diagnostic().code, DiagnosticCode::OdfValidatorFailure);
    }

    #[test]
    fn schema_asset任一byte改變都failclosed() {
        let catalog = SchemaCatalog::load_from_repository_root(repository_root()).unwrap();
        let identity = catalog
            .asset(OdfVersion::V1_2, SchemaRole::Manifest)
            .unwrap()
            .clone();
        let mut bytes = std::fs::read(repository_root().join(&identity.local_path)).unwrap();
        bytes.push(b' ');
        let asset = SchemaAsset {
            identity,
            includes: Vec::new(),
        };
        let error = verify_asset_bytes(&asset, &bytes).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            DiagnosticCode::OdfSchemaHashMismatch
        );
    }

    #[test]
    fn schema路徑不可逃出固定root() {
        assert!(valid_relative_schema_path(Path::new(
            "schemas/odf/1.4/schema.rng"
        )));
        assert!(!valid_relative_schema_path(Path::new("../schema.rng")));
        assert!(!valid_relative_schema_path(Path::new("/schema.rng")));
        assert!(!valid_relative_schema_path(Path::new(
            "schemas/../schema.rng"
        )));
    }
}
