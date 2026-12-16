use crate::{AdapterError, DiagnosticCode, OdfVersion, SchemaRole};
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Component, Path, PathBuf};

/// The schema lock revision pinned by this executable.
pub const SCHEMA_LOCK_REVISION: &str = "2026-09-02.1";
/// The SHA-256 of `schemas/schema-lock.json` pinned by this executable.
pub const SCHEMA_LOCK_SHA256: &str =
    "7e15ecc4a164bd00837c77d600357e562bc21a6f14f8c0785a204545af18ad56";
const RNG_NAMESPACE: &[u8] = b"http://relaxng.org/ns/structure/1.0";

/// The schema lock compiled into this executable, for [`SchemaCatalog::embedded`].
const EMBEDDED_LOCK: &[u8] = include_bytes!("../../../schemas/schema-lock.json");
/// The schema files the lock pins, keyed by their `localPath`, compiled into
/// this executable for [`SchemaCatalog::embedded`].
const EMBEDDED_ASSETS: &[(&str, &[u8])] = &[
    (
        "schemas/odf/1.1/OpenDocument-v1.1-schema.rng",
        include_bytes!("../../../schemas/odf/1.1/OpenDocument-v1.1-schema.rng"),
    ),
    (
        "schemas/odf/1.1/OpenDocument-v1.1-manifest-schema.rng",
        include_bytes!("../../../schemas/odf/1.1/OpenDocument-v1.1-manifest-schema.rng"),
    ),
    (
        "schemas/odf/1.2/OpenDocument-v1.2-schema.rng",
        include_bytes!("../../../schemas/odf/1.2/OpenDocument-v1.2-schema.rng"),
    ),
    (
        "schemas/odf/1.2/OpenDocument-v1.2-manifest-schema.rng",
        include_bytes!("../../../schemas/odf/1.2/OpenDocument-v1.2-manifest-schema.rng"),
    ),
    (
        "schemas/odf/1.3/OpenDocument-v1.3-schema.rng",
        include_bytes!("../../../schemas/odf/1.3/OpenDocument-v1.3-schema.rng"),
    ),
    (
        "schemas/odf/1.3/OpenDocument-v1.3-manifest-schema.rng",
        include_bytes!("../../../schemas/odf/1.3/OpenDocument-v1.3-manifest-schema.rng"),
    ),
    (
        "schemas/odf/1.4/OpenDocument-v1.4-schema.rng",
        include_bytes!("../../../schemas/odf/1.4/OpenDocument-v1.4-schema.rng"),
    ),
    (
        "schemas/odf/1.4/OpenDocument-v1.4-manifest-schema.rng",
        include_bytes!("../../../schemas/odf/1.4/OpenDocument-v1.4-manifest-schema.rng"),
    ),
];

/// A schema asset identity that carries no underlying engine types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAssetIdentity {
    /// The stable asset ID in the lock.
    pub asset_id: String,
    /// The ODF version.
    pub odf_version: OdfVersion,
    /// The schema role.
    pub role: SchemaRole,
    /// The repository-relative schema path.
    pub local_path: PathBuf,
    /// The pinned byte count.
    pub bytes: u64,
    /// The pinned SHA-256.
    pub sha256: String,
}

#[derive(Debug, Clone)]
struct SchemaAsset {
    identity: SchemaAssetIdentity,
    includes: Vec<String>,
}

/// Where a catalog's schema bytes come from.
#[derive(Debug, Clone)]
enum AssetSource {
    /// Files under a repository root, re-read and re-verified on every read.
    Repository(PathBuf),
    /// The bytes compiled into this executable, verified once when the
    /// catalog was built.
    Embedded,
}

/// A fixed catalog whose lock identity, eight assets, and routing completeness
/// have already been verified.
#[derive(Debug, Clone)]
pub struct SchemaCatalog {
    source: AssetSource,
    assets: BTreeMap<(OdfVersion, SchemaRole), SchemaAsset>,
}

impl SchemaCatalog {
    /// Loads the catalog from its fixed location under a trusted repository root.
    ///
    /// # Errors
    ///
    /// Fails closed when the lock or an asset is missing, a hash mismatches,
    /// the format is invalid, a path escapes its root, routing is
    /// incomplete, or a schema reference is not registered.
    pub fn load_from_repository_root(
        repository_root: impl AsRef<Path>,
    ) -> Result<Self, AdapterError> {
        let repository_root = repository_root.as_ref();
        let lock_path = repository_root.join("schemas/schema-lock.json");
        let lock_bytes = std::fs::read(&lock_path)
            .map_err(|_| AdapterError::tool_failure(DiagnosticCode::OdfSchemaAssetMissing, None))?;
        let lock = parse_fixed_lock(&lock_bytes)?;
        let source = AssetSource::Repository(repository_root.to_path_buf());
        let assets = validate_lock_assets(&source, lock)?;
        Ok(Self { source, assets })
    }

    /// Builds the catalog from the schema lock and schema files compiled into
    /// this executable, so no file is read at run time.
    ///
    /// The bytes are checked once, here, against the same pins as
    /// [`Self::load_from_repository_root`] checks the files on disk: the
    /// lock's SHA-256, then each asset's length, SHA-256, and reference
    /// policy.
    ///
    /// # Errors
    ///
    /// Fails closed when the embedded lock or an embedded asset does not
    /// match its pin, an asset the lock lists is not embedded, or routing is
    /// incomplete.
    pub fn embedded() -> Result<Self, AdapterError> {
        let lock = parse_fixed_lock(EMBEDDED_LOCK)?;
        let source = AssetSource::Embedded;
        let assets = validate_lock_assets(&source, lock)?;
        Ok(Self { source, assets })
    }

    /// Returns the pinned lock revision.
    #[must_use]
    pub const fn lock_revision(&self) -> &'static str {
        SCHEMA_LOCK_REVISION
    }

    /// Returns the asset identity for a `(version, role)` pair.
    #[must_use]
    pub fn asset(&self, version: OdfVersion, role: SchemaRole) -> Option<&SchemaAssetIdentity> {
        self.assets
            .get(&(version, role))
            .map(|asset| &asset.identity)
    }

    /// Returns the given asset's verified text. A catalog loaded from a
    /// repository root re-reads and re-verifies the file on every call, so
    /// schema bytes read from disk are never cached without re-checking their
    /// hash; an embedded catalog returns the bytes it verified when it was
    /// built.
    ///
    /// # Errors
    ///
    /// Fails closed when routing is missing, the file is not a regular
    /// file, the bytes or hash have changed, or the reference policy does
    /// not hold.
    pub fn read_verified_asset(
        &self,
        version: OdfVersion,
        role: SchemaRole,
    ) -> Result<(SchemaAssetIdentity, String), AdapterError> {
        let asset = self.assets.get(&(version, role)).ok_or_else(|| {
            AdapterError::tool_failure(DiagnosticCode::OdfSchemaAssetMissing, None)
        })?;
        let bytes = match &self.source {
            AssetSource::Repository(repository_root) => {
                read_and_verify_asset(repository_root, asset)?
            }
            AssetSource::Embedded => embedded_asset_bytes(asset)?.to_vec(),
        };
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
    source: &AssetSource,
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
        match source {
            AssetSource::Repository(repository_root) => {
                read_and_verify_asset(repository_root, asset)?;
            }
            AssetSource::Embedded => verify_asset_bytes(asset, embedded_asset_bytes(asset)?)?,
        }
    }
    Ok(assets)
}

fn embedded_asset_bytes(asset: &SchemaAsset) -> Result<&'static [u8], AdapterError> {
    EMBEDDED_ASSETS
        .iter()
        .find(|(path, _)| Path::new(path) == asset.identity.local_path)
        .map(|(_, bytes)| *bytes)
        .ok_or_else(|| {
            AdapterError::tool_failure(
                DiagnosticCode::OdfSchemaAssetMissing,
                Some(&asset.identity.asset_id),
            )
        })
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
    if bytes.len() as u64 != asset.identity.bytes || sha256(bytes) != asset.identity.sha256 {
        return Err(AdapterError::tool_failure(
            DiagnosticCode::OdfSchemaHashMismatch,
            Some(&asset.identity.asset_id),
        ));
    }
    let references = discover_schema_references(bytes).map_err(|()| {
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
    fn the_fixed_lock_loads_all_six_schemas_with_complete_routing() {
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
    fn the_embedded_catalog_verifies_and_compiles_all_eight_schemas() {
        let catalog = SchemaCatalog::embedded().unwrap();
        assert_eq!(catalog.lock_revision(), SCHEMA_LOCK_REVISION);
        let mut compiled = 0;
        for version in OdfVersion::ALL.iter().copied() {
            for role in [SchemaRole::Document, SchemaRole::Manifest] {
                let schema = catalog.compile(version, role).unwrap();
                assert_eq!(schema.identity().odf_version, version);
                assert_eq!(schema.identity().role, role);
                compiled += 1;
            }
        }
        assert_eq!(compiled, 8);
    }

    #[test]
    fn every_embedded_file_is_one_the_lock_pins() {
        let lock = parse_fixed_lock(EMBEDDED_LOCK).unwrap();
        let pinned: BTreeSet<PathBuf> = lock
            .assets
            .iter()
            .map(|asset| asset.local_path.clone())
            .collect();
        let embedded: BTreeSet<PathBuf> = EMBEDDED_ASSETS
            .iter()
            .map(|(path, _)| PathBuf::from(path))
            .collect();
        assert_eq!(embedded.len(), EMBEDDED_ASSETS.len());
        assert_eq!(embedded, pinned);
    }

    #[test]
    fn any_byte_change_in_the_lock_fails_closed() {
        let mut bytes = std::fs::read(repository_root().join("schemas/schema-lock.json")).unwrap();
        bytes.push(b' ');
        let error = parse_fixed_lock(&bytes).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            DiagnosticCode::OdfSchemaHashMismatch
        );
    }

    #[test]
    fn missing_asset_returns_the_stable_missing_code() {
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
    fn an_unregistered_include_is_never_silently_accepted() {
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
    fn any_byte_change_in_a_schema_asset_fails_closed() {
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
    fn a_schema_path_cannot_escape_the_pinned_root() {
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
