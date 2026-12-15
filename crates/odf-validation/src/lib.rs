//! Validation layer for ODF packages.
//!
//! Schema-version and conformance-profile routing, foreign-content filtering
//! for the `extended-odf` profile, RELAX NG validation of a package's parts
//! through `odf-relaxng`, and the public validation report and diagnostic
//! types with their fixed sort order.

// The moved modules refer to these through `crate::` paths.
use odf_package::inspect::{InspectReport, inspect_package};
use odf_package::{diagnostic, limits};
use odf_xml::xml;

// The validation tests build diagnostics as `crate::Diagnostic`.
#[cfg(test)]
use odf_package::diagnostic::Diagnostic;

pub mod foreign_content;
pub mod validation;
pub mod validation_diagnostic;
