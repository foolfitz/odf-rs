//! Package layer for ODF documents.
//!
//! Raw ZIP container reading, `META-INF/manifest.xml` parsing, resource
//! limits and execution control, the structured diagnostic type shared by
//! every higher layer, and package inspection. This crate does no XML
//! mutation and no schema validation; those live in `odf-xml` and
//! `odf-validation`.

pub mod diagnostic;
pub mod inspect;
pub mod limits;
pub mod manifest;
pub mod zipraw;
