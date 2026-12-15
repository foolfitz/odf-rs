//! XML layer for ODF parts.
//!
//! Bounded, read-only safety pre-scans of XML streams (depth, attribute, and
//! name limits) and namespace-aware mutation. Any XML stream that gets mutated
//! must be serialized by the xot tree serializer; quick-xml is used only for
//! read-only safety pre-scans.

// The moved module refers to these as `crate::diagnostic` and `crate::limits`.
use odf_package::{diagnostic, limits};

pub mod xml;
