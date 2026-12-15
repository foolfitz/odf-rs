//! Read-only projection layer for ODF documents.
//!
//! Projects a document's `content.xml` and `styles.xml` into an ordered node
//! outline with a flattened, resolved computed style and per-property
//! provenance on each node, classifies every style reference it meets, and
//! lays every table of a text document out as a logical grid. Nothing here
//! mutates a document.

// The moved module refers to these as `crate::diagnostic`, `crate::limits`,
// and `crate::xml`.
use odf_package::{diagnostic, limits};
use odf_xml::xml;

pub mod projection;
