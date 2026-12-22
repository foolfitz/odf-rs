//! RELAX NG validation adapter for ODF profiles.
//!
//! This crate is responsible only for schema locking, version/role routing,
//! and stable schema diagnostics. Package lint, manifest, and cross-part
//! checks live in higher layers and are out of scope here.

#![forbid(unsafe_code)]

mod content_chunk;
mod diagnostic;
mod locator;
mod manifest_chunk;
mod schema_lock;
mod types;
mod validator;

pub use diagnostic::{
    AdapterError, DiagnosticCategory, DiagnosticCode, ENGINE_LIMIT_ATTRIBUTE_VALUE,
    ENGINE_LIMIT_ATTRIBUTES, ENGINE_LIMIT_DEPTH, ENGINE_LIMIT_PATTERNS, ENGINE_LIMIT_TEXT,
    Severity, SourcePosition, ValidationDiagnostic,
};
pub use schema_lock::{
    SCHEMA_LOCK_REVISION, SCHEMA_LOCK_SHA256, SchemaAssetIdentity, SchemaCatalog,
};
pub use types::{OdfVersion, SchemaRole, XmlPart};
pub use validator::{
    ENGINE_TEXT_MAX_BYTES, EngineTextFinding, EngineTextReport, InstantRules, OdfSchema,
    ValidationReport,
};
