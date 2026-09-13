//! ODF profile 的 RELAX NG validation adapter。
//!
//! 本 crate 只負責 schema lock、版本／角色 routing 與 stable schema diagnostic。
//! Package lint、manifest 與 cross-part checks 留在上層，不屬於本 crate。

#![forbid(unsafe_code)]

mod content_chunk;
mod diagnostic;
mod locator;
mod manifest_chunk;
mod schema_lock;
mod types;
mod validator;

pub use diagnostic::{
    AdapterError, DiagnosticCategory, DiagnosticCode, Severity, SourcePosition,
    ValidationDiagnostic,
};
pub use schema_lock::{
    SCHEMA_LOCK_REVISION, SCHEMA_LOCK_SHA256, SchemaAssetIdentity, SchemaCatalog,
};
pub use types::{OdfVersion, SchemaRole, XmlPart};
pub use validator::{OdfSchema, ValidationReport};
