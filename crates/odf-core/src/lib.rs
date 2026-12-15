//! Core safety checks for ODF packages, plus namespace-aware XML mutation.
//!
//! Any XML stream that gets mutated must be serialized by the xot tree
//! serializer; quick-xml is used only for read-only safety pre-scans and
//! independent comparison.

pub mod operations;
pub mod package_update;
mod publish;
pub mod repair;
pub mod request_path;
pub mod resource_probe;
pub mod roundtrip;
pub mod semantic_compare;
pub mod style_operations;
pub mod workspace;

// Modules split out into their own crates, re-exported at their old paths.
pub use odf_package::{diagnostic, inspect, limits, manifest, zipraw};
pub use odf_projection::projection;
pub use odf_validation::{foreign_content, validation, validation_diagnostic};
pub use odf_xml::xml;

pub use diagnostic::{Diagnostic, PackageError, Result};
pub use inspect::{EntryObservation, InspectReport, inspect_package, source_fingerprint};
pub use limits::{ExecutionControl, ResourceCondition, ResourceLimits, classify_resource_code};
pub use manifest::{ManifestEntry, ManifestReport, read_manifest};
pub use operations::{
    CellRangeOperation, OperationBatchMutation, OperationMutationReport, OperationPrecondition,
    PresentationTextOperation, RepresentativeOperation, ScalarValue, TextBlockOperation,
    canonical_finite_number, mutate_representative_operations,
};
pub use package_update::{
    PackageUpdatePlan, PackageUpdateReport, RepresentativeOperationPlan,
    RepresentativePackageUpdateReport, UpdatePreservationSummary, ValidatedPackageUpdateReport,
    ValidatedRepresentativePackageUpdateReport, plan_content_xml_update,
    plan_representative_operation_update, update_content_xml, update_content_xml_validated,
    update_representative_operations_validated,
};
pub use package_update::{
    RepairPackageUpdateReport, ValidationVerdict, VerdictUndeterminedCause, plan_repair_operation,
    project_source_document, project_source_tables, update_repair_operation_validated,
    update_repair_operation_validated_detailed,
};
pub use package_update::{
    StylePackageUpdateReport, ValidatedStylePackageUpdateReport, plan_style_operations_update,
    update_style_operations_validated,
};
pub use projection::{
    AnchorCell, ComputedStyleProperty, CoveredCell, DocumentProjection, GridPosition,
    MAX_TABLE_GRID_POSITIONS, MissingCell, ProjectionNode, ProjectionStats, TableCell, TableColumn,
    TableGrid, TableParent, TableRow, TextTables, project_text_document, read_text_tables,
};
pub use repair::{
    MetricDirection, RenamedStyle, RepairExecution, RepairMetric, RepairOperation, StyleFamily,
    execute_repair_operation, measure_repair_metric,
};
pub use request_path::RequestPath;
pub use resource_probe::{XmlResourceProbeReport, XmlResourceRun, probe_xml_resources};
pub use roundtrip::{
    ContainerDifference, PreservationSummary, RoundTripReport, round_trip_package,
};
pub use semantic_compare::{LexicalDifference, SemanticDiffReport, compare_xml_semantics};
pub use style_operations::{
    StyleMutationOutcome, StyleMutationReport, StyleMutationsOutcome, StyleOperation,
    StylePropertyAssignment, mutate_style_operation, mutate_style_operations,
};
pub use validation::{
    ValidationOdfVersion, detect_content_odf_version, diagnose_package_error, validate_package,
};
pub use validation_diagnostic::{
    PackageValidationReport, VALIDATION_PROTOCOL_VERSION, ValidatedPart, ValidationCategory,
    ValidationCode, ValidationDiagnostic, ValidationProfile, ValidationResponse,
    ValidationSeverity, sort_diagnostics,
};
pub use workspace::{OpenedSource, SourceIdentity, Workspace};
pub use xml::{
    MAX_XML_ATTRIBUTES_PER_ELEMENT, MAX_XML_DEPTH, MAX_XML_NAME_BYTES, ReplaceTextCase, TextAnchor,
    XmlMutation, XmlMutationReport, XmlScanReport, XmlSerialization, XmlSerializationReport,
    preflight_xml, preflight_xml_with_limits, replace_bookmark_text, serialize_xml_tree,
};
pub use zipraw::{RawEntry, RawZipReport, read_raw_zip};
