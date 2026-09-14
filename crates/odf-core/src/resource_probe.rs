use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::inspect::{InspectReport, inspect_package};
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::package_update::read_part;
use crate::request_path::RequestPath;
use crate::semantic_compare::{SemanticDiffReport, compare_xml_semantics};
use crate::workspace::Workspace;
use crate::xml::serialize_xml_tree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Instant;

const TARGET_PART: &str = "content.xml";
const MAX_ITERATIONS: u64 = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlResourceProbeReport {
    pub verdict: String,
    pub source_path: String,
    pub source_unchanged: bool,
    pub iterations: u64,
    pub content_xml_bytes: u64,
    pub source: InspectReport,
    pub semantic_diff: SemanticDiffReport,
    pub runs: Vec<XmlResourceRun>,
    pub byte_deterministic: bool,
    pub normalized_verdict_deterministic: bool,
    pub first_window_rss_median_kib: u64,
    pub last_window_rss_median_kib: u64,
    pub allowed_rss_growth_kib: u64,
    pub leak_trend_evaluated: bool,
    pub leak_trend_pass: bool,
    pub peak_rss_kib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlResourceRun {
    pub iteration: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub node_count_before: u64,
    pub node_count_after_reload: u64,
    pub preflight_millis: u64,
    pub parse_millis: u64,
    pub serialize_millis: u64,
    pub reload_millis: u64,
    pub compare_millis: u64,
    pub output_sha256: String,
    pub rss_after_drop_kib: u64,
    pub peak_rss_kib: u64,
}

pub fn probe_xml_resources(
    workspace: &Workspace,
    source_path: &RequestPath,
    iterations: u64,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<XmlResourceProbeReport> {
    if !(1..=MAX_ITERATIONS).contains(&iterations) {
        return Err(PackageError::new(
            Diagnostic::error("ITERATION_COUNT_INVALID").boundary(
                "iterations",
                iterations,
                MAX_ITERATIONS,
            ),
        ));
    }
    let mut source = workspace.open_source(source_path)?;
    let original_identity = source.identity;
    let before = inspect_package(&mut source.file, limits, control)?;
    let content = read_part(&source.file, TARGET_PART, limits, control)?;
    let mut runs = Vec::with_capacity(iterations as usize);
    let mut first_semantic = None;

    for iteration in 0..iterations {
        control.check()?;
        let (metrics, semantic) = {
            let serialization = serialize_xml_tree(&content, control)?;
            let compare_started = Instant::now();
            let semantic = compare_xml_semantics(&content, &serialization.bytes, None, control)?;
            let compare_millis = elapsed_millis(compare_started);
            let metrics = XmlResourceRun {
                iteration: iteration + 1,
                input_bytes: serialization.report.input_bytes,
                output_bytes: serialization.report.output_bytes,
                node_count_before: serialization.report.node_count_before,
                node_count_after_reload: serialization.report.node_count_after_reload,
                preflight_millis: serialization.report.preflight_millis,
                parse_millis: serialization.report.parse_millis,
                serialize_millis: serialization.report.serialize_millis,
                reload_millis: serialization.report.reload_millis,
                compare_millis,
                output_sha256: sha256(&serialization.bytes),
                rss_after_drop_kib: 0,
                peak_rss_kib: 0,
            };
            (metrics, semantic)
        };
        let mut metrics = metrics;
        let (rss, peak) = process_memory_kib()?;
        metrics.rss_after_drop_kib = rss;
        metrics.peak_rss_kib = peak;
        if first_semantic.is_none() {
            first_semantic = Some(semantic);
        } else if first_semantic.as_ref() != Some(&semantic) {
            return Err(PackageError::code("SEMANTIC_VERDICT_NONDETERMINISTIC"));
        }
        runs.push(metrics);
    }

    let first_hash = &runs[0].output_sha256;
    let byte_deterministic = runs.iter().all(|run| &run.output_sha256 == first_hash);
    let window = runs.len().min(5);
    let first_window_rss_median_kib = median(
        runs.iter()
            .take(window)
            .map(|run| run.rss_after_drop_kib)
            .collect(),
    );
    let last_window_rss_median_kib = median(
        runs.iter()
            .rev()
            .take(window)
            .map(|run| run.rss_after_drop_kib)
            .collect(),
    );
    let allowed_rss_growth_kib = (16 * 1024_u64).max(first_window_rss_median_kib / 10);
    let leak_trend_evaluated = iterations >= 10;
    let leak_trend_pass = !leak_trend_evaluated
        || last_window_rss_median_kib
            <= first_window_rss_median_kib.saturating_add(allowed_rss_growth_kib);
    if !leak_trend_pass {
        return Err(PackageError::new(
            Diagnostic::error("XML_RSS_GROWTH_EXCEEDED").boundary(
                "lastWindowRssMedianKiB",
                last_window_rss_median_kib,
                first_window_rss_median_kib.saturating_add(allowed_rss_growth_kib),
            ),
        ));
    }

    let mut reopened = workspace.open_source(source_path)?;
    if reopened.identity != original_identity {
        return Err(PackageError::code("SOURCE_IDENTITY_CHANGED_DURING_PROBE"));
    }
    let after = inspect_package(&mut reopened.file, limits, control)?;
    if after.source_sha256 != before.source_sha256 {
        return Err(PackageError::code("SOURCE_CHANGED_DURING_PROBE"));
    }

    let semantic_diff =
        first_semantic.ok_or_else(|| PackageError::code("SEMANTIC_REPORT_MISSING"))?;
    Ok(XmlResourceProbeReport {
        verdict: "PASS".to_owned(),
        source_path: source_path.as_str().to_owned(),
        source_unchanged: true,
        iterations,
        content_xml_bytes: content.len() as u64,
        source: before,
        semantic_diff,
        byte_deterministic,
        normalized_verdict_deterministic: true,
        first_window_rss_median_kib,
        last_window_rss_median_kib,
        allowed_rss_growth_kib,
        leak_trend_evaluated,
        leak_trend_pass,
        peak_rss_kib: runs.iter().map(|run| run.peak_rss_kib).max().unwrap_or(0),
        runs,
    })
}

fn process_memory_kib() -> Result<(u64, u64)> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|_| PackageError::code("RSS_METRIC_UNAVAILABLE"))?;
    let rss = status_value_kib(&status, "VmRSS:")?;
    let peak = status_value_kib(&status, "VmHWM:")?;
    Ok((rss, peak))
}

fn status_value_kib(status: &str, label: &str) -> Result<u64> {
    let line = status
        .lines()
        .find(|line| line.starts_with(label))
        .ok_or_else(|| PackageError::code("RSS_METRIC_UNAVAILABLE"))?;
    let mut fields = line.split_ascii_whitespace();
    if fields.next() != Some(label) {
        return Err(PackageError::code("RSS_METRIC_UNAVAILABLE"));
    }
    let value = fields
        .next()
        .ok_or_else(|| PackageError::code("RSS_METRIC_UNAVAILABLE"))?
        .parse()
        .map_err(|_| PackageError::code("RSS_METRIC_UNAVAILABLE"))?;
    if fields.next() != Some("kB") {
        return Err(PackageError::code("RSS_METRIC_UNAVAILABLE"));
    }
    Ok(value)
}

fn median(mut values: Vec<u64>) -> u64 {
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        values[middle - 1]
            .saturating_add(values[middle])
            .saturating_div(2)
    } else {
        values[middle]
    }
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn elapsed_millis(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn in_process_three_iterations_are_deterministic_and_leave_source_unchanged() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation");
        let workspace = Workspace::open(&root).unwrap();
        let report = probe_xml_resources(
            &workspace,
            &RequestPath::parse("PRESERVATION-ODT.odt").unwrap(),
            3,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(report.runs.len(), 3);
        assert!(report.source_unchanged);
        assert!(report.byte_deterministic);
        assert!(report.normalized_verdict_deterministic);
        assert!(!report.leak_trend_evaluated);
        assert!(report.leak_trend_pass);
        assert!(report.peak_rss_kib > 0);
    }

    #[test]
    fn iteration_count_boundary_fails_closed() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation");
        let workspace = Workspace::open(&root).unwrap();
        for iterations in [0, MAX_ITERATIONS + 1] {
            assert_eq!(
                probe_xml_resources(
                    &workspace,
                    &RequestPath::parse("PRESERVATION-ODT.odt").unwrap(),
                    iterations,
                    &ResourceLimits::default(),
                    &ExecutionControl::default()
                )
                .unwrap_err()
                .to_string(),
                "ITERATION_COUNT_INVALID"
            );
        }
    }
}
