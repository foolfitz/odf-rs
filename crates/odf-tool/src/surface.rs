//! A walker that cross-checks the response schema against the frozen
//! classification table in both directions.
//!
//! This whole module is test code (pulled in from `lib.rs` via
//! `#[cfg(test)]`). It enforces three mechanical conditions on that table:
//!
//! 1. **No omissions**: every key the schema enumerates has exactly one row
//!    in the classification table. The reverse mutation "delete any row from
//!    the table" must turn this red.
//! 2. **No orphans**: every schema-sourced row in the classification table
//!    exists in the enumeration. The reverse mutation "delete any path from
//!    the response schema" must turn this red.
//! 3. **Consistent stamping**: the `protocolSchemaSha256` recorded in the
//!    table matches the build constant `ODF_RS_PROTOCOL_SCHEMA_SHA256`.
//!
//! On top of that:
//!
//! - Every visited object node must assert for itself that
//!   `additionalProperties` is exactly `false`, and must never silently
//!   inherit that guarantee from an external checker outside the current
//!   gate set. Any schema combinator this walker does not understand, or a
//!   `$ref` pointing outside this file, must turn it red.
//! - Whether a non-`required` property is present or absent is itself an
//!   outcome-dependent, externally observable fact that the branch axis
//!   cannot capture; the walker mechanically forces every such property to
//!   have its own `PRESENCE` row, via the `required` set difference.
//! - `errorResponse`'s `result` must **not** be special-cased down to a
//!   single key.
//! - Observable behavior outside the schema itself is frozen as a **literal
//!   list** in this test's own source; adding a fourth item means editing
//!   this file, and deleting any item from the list must turn the test red.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The schema keywords this walker understands. Anything outside this set
/// must always turn it red — silently skipping over a combinator it does
/// not read is a check that is narrower than what it claims to cover.
///
/// **This list splits into two classes, along the line of "does it affect
/// path enumeration"**: `oneOf`/`anyOf`/`items`/`properties`/`$ref` are
/// **structural** keywords that this walker processes one by one;
/// `minItems`/`maxItems`/`uniqueItems`/`minLength`/`pattern`/`minimum` and
/// the like are **value-domain constraints** that add or remove no paths,
/// so they are simply listed as known without further handling. The
/// keywords that must be blocked (`patternProperties`,
/// `unevaluatedProperties`, `allOf`, `if`, `$dynamicRef`) are all
/// structural, and none of them belong in this list.
///
/// `uniqueItems` was first observed only after the whole-document audit
/// went live: it already existed inside `$defs.capabilities`, a place the
/// older walker never reached. It is also an instance of a broader gap —
/// constraint drift that a path-keyed model cannot see: listing a keyword
/// as known does **not** make a change to its value domain observable;
/// that gap is a separate, acknowledged limitation.
const KNOWN_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "$defs",
    "$ref",
    "type",
    "const",
    "enum",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "oneOf",
    "anyOf",
    "format",
];

const RESULT_KINDS: &[&str] = &[
    "repairPlanResult",
    "repairCommitResult",
    "applyPlanResult",
    "applyCommitResult",
];

const ENVELOPE_KINDS: &[&str] = &["successResponse", "errorResponse"];

/// A **channel registry** for behavior observable outside the schema
/// itself, frozen in the test source.
///
/// This replaces an earlier flat, three-item enumeration. The keys are the
/// four boundary channels of a single-shot process — a process has exactly
/// four boundary channels, and the completeness of that set rests on the
/// process model and the sandbox discipline documented elsewhere, not on
/// this file. Each channel gets exactly one disposition: it is either
/// broken out into table rows, or named and excluded with its justifying
/// clause.
///
/// **Why a registry instead of a flat list**: an earlier version only
/// checked that "the table and the list agree with each other," never that
/// either one was complete, and both lists came from the same hand — no
/// number backed up the claim that there were exactly six rows. Breaking
/// the channels out by name forces any gap into one specific, named
/// channel: if someone later proposes a tenth observable, review can ask
/// "which channel does it belong to, and why did that channel's breakdown
/// miss it" instead of pointing at unclaimed ground.
///
/// **The honest limits of this completeness claim**: (i) the completeness
/// of the channel list itself rests on the process-model premise, not on a
/// machine check; (ii) the completeness of the breakdown *within* a channel
/// is a prose argument, spot-checked channel by channel in review, and is
/// not at the same level of rigor as the mechanical completeness on the
/// schema side. This is an acknowledged residual gap.
struct BoundaryChannel {
    name: &'static str,
    rows: &'static [&'static str],
    exclusions: &'static [(&'static str, &'static str)],
}

const BOUNDARY_CHANNELS: &[BoundaryChannel] = &[
    BoundaryChannel {
        name: "exit-status",
        rows: &[".processExitCode==0", ".processExitCode!=0"],
        exclusions: &[],
    },
    BoundaryChannel {
        name: "stdout",
        // The response schema's value rows and PRESENCE rows are covered
        // separately by the no-omissions/no-orphans checks.
        rows: &[
            ".responseBytes.transportFrame",
            ".responseBytes.jsonEncoding",
            ".resourceResponseLimit.stdoutCapBehaviour",
            // stdout grew from three rows to four. The registry's keys are
            // **observation channels** (where an observable is read from),
            // not causes — wall-clock timeout and a cancellation flag are
            // causes; the finest-grained discriminator available for this
            // row is the stdout envelope's `.error.code` (the exit code
            // alone only distinguishes one class, and cannot tell deadline,
            // cancel, and response-limit apart).
            ".resourceOutcome.deadlineOrCancel",
        ],
        exclusions: &[],
    },
    BoundaryChannel {
        name: "stderr",
        rows: &[],
        exclusions: &[("all of stderr", "C-14")],
    },
    BoundaryChannel {
        name: "filesystem",
        rows: &[
            ".artifactBytes.declaredRewrittenPartContent",
            ".artifactBytes.undeclaredEntryRawBytes",
            ".artifactBytes.containerEncoding",
            ".workspaceEffects.publishTransaction",
        ],
        exclusions: &[("artifact file metadata (mtime, permissions)", "C-16")],
    },
];

/// The cardinality keywords an ancestor array node contributes to every one
/// of its descendants' rows.
///
/// A container node has no row of its own, so without folding these in, a
/// change to `.operations`'s `maxItems` would move not a single row on the
/// table — exactly the gap a naive "just take the leaf node's fragment"
/// design would leave open.
const CARDINALITY: &[&str] = &["minItems", "maxItems", "uniqueItems"];

/// Deterministic canonicalization. Must match a companion Python
/// implementation's canonical-JSON function byte for byte.
///
/// `serde_json::Value`'s map is a `BTreeMap` when `preserve_order` is not
/// enabled, so `to_string` already produces "keys sorted, no whitespace,
/// non-ASCII left as raw UTF-8" — which lines up with Python's
/// `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
/// **This alignment is not simply assumed**: if the two sides ever compute
/// different fingerprints, the cross-check test immediately turns red —
/// that is a deliberate red light by design, not an accident.
fn constraint_sha256(payload: &Value) -> String {
    Sha256::digest(payload.to_string().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The fragment that governs a value row: the fully resolved subschema
/// tree, plus the cardinality of any ancestor arrays.
fn value_fingerprint(node: &Value, ancestors: &[Value], ref_siblings: &[Value]) -> String {
    constraint_sha256(&serde_json::json!({
        "ancestorArrays": ancestors,
        "fragment": node,
        // A `$ref` node's sibling keys are combined with the referenced
        // schema under JSON Schema's conjunction semantics, so they belong
        // in the fragment alongside the fully resolved subschema tree.
        "refSiblings": ref_siblings,
    }))
}

/// The fragment that governs a `PRESENCE` row: the parent object's
/// `required` set together with the property's name.
fn presence_fingerprint(parent: &Value, name: &str) -> String {
    let mut required: Vec<&str> = parent
        .get("required")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    required.sort_unstable();
    constraint_sha256(&serde_json::json!({
        "property": name,
        "required": required,
    }))
}

/// The attribution enumeration has exactly three classes, with **no
/// "unclassified" value**.
///
/// The in-scope components and the values for out-of-scope reasons form a
/// **closed set**, so they are listed literally; named channels are an open
/// family, collected under the `channel:<non-empty name>` form (the literal
/// the classification table writes when it declares that family is exactly
/// `channel:<name>`). This list is its own const because the
/// classification table's `attributionValues` field must be mechanically
/// reconcilable against it — in an earlier version that field was written
/// in exactly one place and read in zero, so the two lists could drift
/// apart from each other with no test ever turning red.
const CLOSED_ATTRIBUTIONS: &[&str] = &[
    "component:1",
    "component:2",
    "component:3",
    "component:4",
    "component:5",
    "outside:a",
    "outside:b",
    "outside:c",
    "outside:d",
    "outside:d-prime",
    "outside:d-double-prime",
];

/// The literal the classification table uses to declare the open channel family.
const CHANNEL_FAMILY_LITERAL: &str = "channel:<name>";

/// Every authorized `(clause, attribution)` **pair**, together with its
/// current row count.
///
/// An earlier version froze only the **set of values** for `clause →
/// attribution`. That is not enough: `clause` and `attribution` live on the
/// same row, so a single edit can change both cells at once while leaving
/// both sides' sets unchanged — the large majority of rows in the real
/// table could be silently reclassified this way. The boundary an earlier
/// version claimed for itself ("changing the clause under a single-valued
/// clause must turn red") did not match its actual boundary ("this row's
/// `(clause, attribution)` pair is unique across the table") — measurement
/// showed almost all of the affected rows falsified that claim.
///
/// This registry raises the comparison to a **multiset**: every authorized
/// pair carries its row count. Any **single-row** reclassification —
/// changing `attribution`, changing `clause`, or changing both cells at
/// once — must make exactly two pairs' row counts differ, or produce a pair
/// outside the registry, so it must turn red. **This is guaranteed
/// arithmetically**, and was additionally verified empirically by
/// exhaustively enumerating every "reclassify one row into an existing
/// pair" construction against the live table, with zero surviving green.
///
/// **From here the registry carries two distinct properties, kept
/// honestly separate**: the set of pairs is an **authorization
/// relationship**, checkable row by row against the source clauses; the row
/// counts are a **frozen population snapshot**, not checkable against the
/// clauses themselves, only against the classification table's diff. This
/// is not the usual kind of silent sync debt, where drift goes unnoticed —
/// here, drift always turns red; what it buys is the guaranteed noisiness
/// of "any row-count change must edit the registry in the same commit."
///
/// **The honest limits of this guarantee**: the edits that stay green are
/// exactly the two-column edits that leave the multiset unchanged — a
/// balanced swap across multiple rows (the smallest case: two rows trade
/// distinct pairs), and updating the table and this registry together in
/// the same commit — and the machine does **not** verify that a given
/// clause actually authorizes a given row's attribution. That is guarded
/// instead by the visibility of diffs to the frozen table and by clause-by-
/// clause review of the registry's diff.
const CLAUSE_ATTRIBUTIONS: &[(&str, &str, usize)] = &[
    ("ADR-0069 裁決 K-9", "channel:readContract:validate", 1),
    // Three rows for `repairCommitResult .operations[].renamed[].{site,oldName,newName}`.
    ("AQ-2.3", "component:2", 3),
    ("C-11", "channel:provenance", 1),
    ("C-11", "component:1", 2),
    ("C-11", "outside:b", 5),
    ("C-12", "component:1", 1),
    ("C-12", "outside:b", 13),
    ("C-13", "channel:PROTOCOL_VERSION", 2),
    ("C-13", "channel:provenance", 6),
    ("C-13", "channel:toolIdentity", 4),
    ("C-16", "channel:PROTOCOL_VERSION", 2),
    ("C-16", "outside:d", 1),
    ("C-19", "outside:c", 1),
    ("C-2", "component:1", 8),
    ("C-2", "component:2", 4),
    ("C-2", "component:3", 4),
    ("C-2", "component:5", 2),
    ("C-3", "component:1", 78),
    ("C-4", "outside:b", 27),
    ("C-5", "outside:a", 25),
    ("C-6", "outside:d-double-prime", 6),
    ("C-7", "component:1", 2),
    ("C-8", "component:1", 2),
    ("C-8", "component:2", 2),
    ("C-8", "outside:a", 1),
    ("C-8", "outside:d", 1),
    ("§2.1 成分 3", "component:3", 4),
    ("§2.1 成分 4", "component:4", 4),
    ("§2.1 成分 5", "component:5", 3),
    ("§2.3 (a)", "component:1", 2),
    ("§2.3 (a)", "outside:a", 4),
    ("§2.3 (b)", "outside:b", 15),
    ("§2.3 (d′)", "outside:d-prime", 4),
    (
        "裁決 §9（settled 列逐列複核；出處為工單 §3）",
        "component:1",
        16,
    ),
];

/// A roster of the named channels that **actually appear** in the
/// classification table, frozen in the test source.
///
/// **This gap was found by measurement**: changing
/// `channel:readContract:validate` to `channel:readContract:validte` (one
/// letter) in the table left every walker test **green** — no orphans (the
/// path is still there), no omissions (no key disappeared), the constraint
/// fingerprint (it only covers the constraint, not the attribution), the
/// known-clause check (the `clause` column did not move), attribution
/// validity (a non-empty `channel:` prefix is all that is checked), and the
/// bundle stamp (the schema bytes did not move) — every existing gate was
/// blind to it.
///
/// This is the dual of a separate check: that one blocks "a value is
/// declared with no members," this one blocks "a name has a member, but no
/// one ever declared it." The family is opened by an ADR; its point-in-time
/// membership is closed mechanically.
///
/// **A channel that an ADR has named but that has zero table rows does not
/// enter this roster** (for example, `readContract:inspect`,
/// `readContract:project`, `registryVersion`, `SCHEMA_LOCK_REVISION`) — if
/// the roster instead collected "every channel any ADR ever named," it
/// would become a second authority disconnected from the table, letting the
/// two drift apart from each other. Collecting only "names that actually
/// appear on the table" means every entry is backed by a real row; a
/// channel enters the roster the day it gets its first row.
const KNOWN_CHANNELS: &[(&str, &str)] = &[
    ("PROTOCOL_VERSION", "C-13／C-16"),
    ("provenance", "C-13"),
    // The note must be the **clause name itself**, not "clause name plus a
    // sub-item" — the note must be mechanically checkable back against the
    // known-clause list, which is exactly what it is there to do.
    ("readContract:validate", "ADR-0069 裁決 K-9"),
    ("toolIdentity", "C-13"),
];

fn attribution_is_valid(value: &str) -> bool {
    CLOSED_ATTRIBUTIONS.contains(&value)
        || value
            .strip_prefix("channel:")
            .is_some_and(|name| !name.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub kind: String,
    pub path: String,
    pub variant: String,
}

pub struct Walker<'a> {
    defs: &'a serde_json::Map<String, Value>,
}

impl<'a> Walker<'a> {
    pub fn new(document: &'a Value) -> Result<Self, String> {
        let defs = document
            .get("$defs")
            .and_then(Value::as_object)
            .ok_or_else(|| "response schema has no $defs".to_owned())?;
        Ok(Self { defs })
    }

    /// Every visited node asserts closure and combinator understandability for itself.
    fn audit(&self, node: &Value, where_: &str) -> Result<(), String> {
        let object = node
            .as_object()
            .ok_or_else(|| format!("{where_}: schema node is not an object"))?;
        for key in object.keys() {
            if !KNOWN_KEYWORDS.contains(&key.as_str()) {
                return Err(format!("{where_}: unknown schema keyword `{key}`"));
            }
        }
        if let Some(reference) = object.get("$ref").and_then(Value::as_str)
            && !reference.starts_with("#/$defs/")
        {
            return Err(format!("{where_}: $ref `{reference}` points outside this file"));
        }
        let is_object = object.get("type").and_then(Value::as_str) == Some("object")
            || object.contains_key("properties");
        if is_object && object.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err(format!(
                "{where_}: object is not closed, additionalProperties = {:?}",
                object.get("additionalProperties")
            ));
        }
        Ok(())
    }

    fn branch_label(&self, branch: &Value) -> String {
        if let Some(reference) = branch.get("$ref").and_then(Value::as_str) {
            return reference.rsplit('/').next().unwrap_or(reference).to_owned();
        }
        let mut parts = Vec::new();
        let required: BTreeSet<&str> = branch
            .get("required")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for name in &required {
            let Some(property) = branch.get("properties").and_then(|p| p.get(*name)) else {
                continue;
            };
            if let Some(constant) = property.get("const") {
                parts.push(format!("{name}={constant}"));
            } else if let Some(values) = property.get("enum").and_then(Value::as_array) {
                let joined = values
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>()
                    .join("|");
                parts.push(format!("{name}={joined}"));
            }
        }
        if !parts.is_empty() {
            return parts.join(",");
        }
        if !required.is_empty() {
            return format!(
                "required=[{}]",
                required.iter().copied().collect::<Vec<_>>().join(",")
            );
        }
        format!(
            "<{}>",
            branch.get("type").and_then(Value::as_str).unwrap_or("?")
        )
    }

    /// Sibling branch labels must be in one-to-one correspondence with the
    /// branches; a name collision would merge two distinct outcomes into one key.
    fn branch_labels(&self, branches: &[Value], where_: &str) -> Result<Vec<String>, String> {
        let labels: Vec<String> = branches.iter().map(|b| self.branch_label(b)).collect();
        let unique: BTreeSet<&String> = labels.iter().collect();
        if unique.len() != labels.len() {
            return Err(format!("{where_}: branch labels collide {labels:?}"));
        }
        Ok(labels)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        node: &Value,
        path: &str,
        variant: &[String],
        seen: &BTreeSet<String>,
        values: &mut Vec<(String, Vec<String>, String)>,
        presence: &mut Vec<(String, Vec<String>, String)>,
        ancestors: &[Value],
        ref_siblings: &[Value],
    ) -> Result<(), String> {
        let where_ = if path.is_empty() { "." } else { path };
        self.audit(node, where_)?;
        if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            let name = reference.rsplit('/').next().unwrap_or(reference).to_owned();
            if seen.contains(&name) {
                values.push((
                    format!("{path}[RECURSIVE]"),
                    variant.to_vec(),
                    value_fingerprint(node, ancestors, ref_siblings),
                ));
                return Ok(());
            }
            let mut seen = seen.clone();
            seen.insert(name.clone());
            let target = self
                .defs
                .get(&name)
                .ok_or_else(|| format!("{where_}: $defs is missing `{name}`"))?;
            // A `$ref`'s sibling keys are carried down along with the
            // resolution; otherwise they would never enter any row's fragment.
            let mut carried = ref_siblings.to_vec();
            if let Some(map) = node.as_object() {
                let siblings: serde_json::Map<String, Value> = map
                    .iter()
                    .filter(|(key, _)| key.as_str() != "$ref")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                if !siblings.is_empty() {
                    carried.push(Value::Object(siblings));
                }
            }
            return self.walk(
                target, path, variant, &seen, values, presence, ancestors, &carried,
            );
        }
        for keyword in ["oneOf", "anyOf"] {
            if let Some(branches) = node.get(keyword).and_then(Value::as_array) {
                let labels = self.branch_labels(branches, where_)?;
                for (branch, label) in branches.iter().zip(labels) {
                    let mut next = variant.to_vec();
                    next.push(format!("{where_}={label}"));
                    self.walk(
                        branch,
                        path,
                        &next,
                        seen,
                        values,
                        presence,
                        ancestors,
                        ref_siblings,
                    )?;
                }
                return Ok(());
            }
        }
        if let Some(items) = node.get("items") {
            // A container node has no row of its own; its cardinality
            // keywords are folded into each descendant row's fragment.
            let mut carried = ancestors.to_vec();
            let object = node.as_object().map(|map| {
                map.iter()
                    .filter(|(key, _)| CARDINALITY.contains(&key.as_str()))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<serde_json::Map<String, Value>>()
            });
            carried.push(Value::Object(object.unwrap_or_default()));
            return self.walk(
                items,
                &format!("{path}[]"),
                variant,
                seen,
                values,
                presence,
                &carried,
                ref_siblings,
            );
        }
        if let Some(properties) = node.get("properties").and_then(Value::as_object) {
            let required: BTreeSet<&str> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (name, child) in properties {
                let child_path = format!("{path}.{name}");
                if !required.contains(name.as_str()) {
                    // Presence itself is an outcome-dependent, externally observable fact.
                    presence.push((
                        child_path.clone(),
                        variant.to_vec(),
                        presence_fingerprint(node, name),
                    ));
                }
                self.walk(
                    child,
                    &child_path,
                    variant,
                    seen,
                    values,
                    presence,
                    ancestors,
                    ref_siblings,
                )?;
            }
            return Ok(());
        }
        values.push((
            path.to_owned(),
            variant.to_vec(),
            value_fingerprint(node, ancestors, ref_siblings),
        ));
        Ok(())
    }

    /// Asserts closure and combinator understandability across **the whole
    /// document**, not just the parts the key enumeration reaches.
    ///
    /// **This is kept separate from `keys()` because their domains
    /// differ.** `keys()` only walks what the version surface reaches, but
    /// the closure requirement is not limited to the `result` `$defs` —
    /// it applies uniformly to the envelope and every nested object.
    /// Hanging the closure assertion off the enumeration's traversal would
    /// shrink the assertion's domain down to the enumeration's domain: an
    /// earlier version covered only 38 of 49 `$defs` this way, because
    /// once `successResponse.result` is folded down to a single key,
    /// `inspectResult`, `projectResult`, `validateResult`, and their
    /// private sub-definitions — 11 definitions in all — were never
    /// audited, and `$defs.capabilities` alone contained three
    /// `uniqueItems` keywords (unknown to this walker) that the older
    /// version let through green.
    pub fn audit_document(&self, document: &Value) -> Result<usize, String> {
        fn visit(
            walker: &Walker<'_>,
            node: &Value,
            where_: &str,
            audited: &mut usize,
        ) -> Result<(), String> {
            match node {
                Value::Object(map) => {
                    if map.contains_key("type")
                        || map.contains_key("properties")
                        || map.contains_key("$ref")
                        || map.contains_key("oneOf")
                        || map.contains_key("anyOf")
                        || map.contains_key("items")
                        || map.contains_key("enum")
                        || map.contains_key("const")
                    {
                        walker.audit(node, where_)?;
                        *audited += 1;
                    }
                    for (key, value) in map {
                        if key == "properties" || key == "$defs" {
                            let Some(children) = value.as_object() else {
                                return Err(format!("{where_}.{key} is not an object"));
                            };
                            for (name, child) in children {
                                visit(walker, child, &format!("{where_}.{name}"), audited)?;
                            }
                        } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                            visit(walker, value, &format!("{where_}.{key}"), audited)?;
                        }
                    }
                    Ok(())
                }
                Value::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        visit(walker, item, &format!("{where_}[{index}]"), audited)?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        let mut audited = 0;
        visit(self, document, "#", &mut audited)?;
        Ok(audited)
    }

    /// **Fully resolves** every `$ref` inside a subschema tree, for use by
    /// the fragment fingerprint.
    ///
    /// A row's governing fragment is defined as the full subschema tree
    /// within that key's variant branch, **after every `$ref` has been
    /// resolved**. `walk()` resolves `$ref` at every point it descends,
    /// but the folded row for `successResponse.result` used to hand the
    /// fingerprint function the **unresolved** `{"oneOf":[{"$ref": …}, …]}`
    /// node directly, so `inspectResult`, `projectResult`, and their
    /// private sub-definitions never entered any row's fragment at all —
    /// which meant the schema's one `description` field carrying real
    /// semantic content could be flipped with every test still green.
    ///
    /// A cyclic `$ref` is stopped using the `seen` set carried along the
    /// path, leaving a `$refUnresolved` marker in its place — this is
    /// **not a silent drop**: a cycle that was silently dropped would be
    /// indistinguishable, in the fingerprint, from one that never existed.
    fn resolve_refs(&self, node: &Value, seen: &BTreeSet<String>) -> Result<Value, String> {
        match node {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    let name = reference.rsplit('/').next().unwrap_or(reference).to_owned();
                    // A `$ref` node's **sibling keys**: under JSON Schema
                    // 2020-12 they combine with the referenced schema under
                    // conjunction, so the "fully resolved subschema tree"
                    // must include them. An earlier version left the node
                    // the instant it saw `$ref`, so sibling keys never
                    // entered the fragment at all — meaning an in-scope
                    // field's value domain could be tightened with every
                    // test still green.
                    let siblings: serde_json::Map<String, Value> = map
                        .iter()
                        .filter(|(key, _)| key.as_str() != "$ref")
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect();
                    if seen.contains(&name) {
                        return Ok(serde_json::json!({
                            "$refUnresolved": name,
                            "$refSiblings": siblings,
                        }));
                    }
                    let target = self
                        .defs
                        .get(&name)
                        .ok_or_else(|| format!("$defs is missing `{name}` (while resolving a fragment)"))?;
                    let mut next = seen.clone();
                    next.insert(name);
                    let resolved = self.resolve_refs(target, &next)?;
                    if siblings.is_empty() {
                        return Ok(resolved);
                    }
                    // The conjunction is represented in named form; this
                    // does not pretend to implement JSON Schema's merge
                    // semantics — what this field needs is **visibility**:
                    // when a sibling key moves, the fingerprint moves too.
                    let mut resolved_siblings = serde_json::Map::new();
                    for (key, value) in &siblings {
                        resolved_siblings.insert(key.clone(), self.resolve_refs(value, seen)?);
                    }
                    return Ok(serde_json::json!({
                        "$refResolved": resolved,
                        "$refSiblings": Value::Object(resolved_siblings),
                    }));
                }
                let mut out = serde_json::Map::new();
                for (key, value) in map {
                    out.insert(key.clone(), self.resolve_refs(value, seen)?);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => Ok(Value::Array(
                items
                    .iter()
                    .map(|item| self.resolve_refs(item, seen))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            other => Ok(other.clone()),
        }
    }

    /// Enumerates every `(kind, path, variant)` key, including `PRESENCE` rows.
    pub fn keys(&self) -> Result<BTreeSet<Key>, String> {
        Ok(self.keys_with_constraints()?.into_keys().collect())
    }

    /// Same as `keys()`, but each row also carries its constraint fingerprint.
    ///
    /// **The two share a single traversal on purpose**: if the fingerprint
    /// were computed by a second, independent traversal, the two
    /// traversals could disagree about which node governs a given row's
    /// fragment, and nothing would ever notice. `schemaExternal` rows are
    /// not included here — what they refer to is not inside the response
    /// schema.
    pub fn keys_with_constraints(&self) -> Result<BTreeMap<Key, String>, String> {
        let mut keys: BTreeMap<Key, String> = BTreeMap::new();
        let mut push = |kind: &str, path: String, variant: String, constraint: String| {
            let key = Key {
                kind: kind.to_owned(),
                path,
                variant,
            };
            if keys.insert(key.clone(), constraint).is_some() {
                return Err(format!("two different traversal paths produced the same key: {key:?}"));
            }
            Ok(())
        };
        let render = |variant: &[String]| -> String {
            if variant.is_empty() {
                "*".to_owned()
            } else {
                variant.join(" & ")
            }
        };
        let render_presence = |variant: &[String]| -> String {
            if variant.is_empty() {
                "PRESENCE".to_owned()
            } else {
                format!("PRESENCE & {}", variant.join(" & "))
            }
        };
        for kind in RESULT_KINDS {
            let (mut values, mut presence) = (Vec::new(), Vec::new());
            let reference = serde_json::json!({ "$ref": format!("#/$defs/{kind}") });
            self.walk(
                &reference,
                "",
                &[],
                &BTreeSet::new(),
                &mut values,
                &mut presence,
                &[],
                &[],
            )?;
            for (path, variant, constraint) in values {
                push(kind, path, render(&variant), constraint)?;
            }
            for (path, variant, constraint) in presence {
                push(kind, path, render_presence(&variant), constraint)?;
            }
        }
        for kind in ENVELOPE_KINDS {
            let node = self
                .defs
                .get(*kind)
                .ok_or_else(|| format!("$defs is missing `{kind}`"))?;
            self.audit(node, kind)?;
            let properties = node
                .get("properties")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{kind} has no properties"))?;
            let required: BTreeSet<&str> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (name, child) in properties {
                let path = format!(".{name}");
                if !required.contains(name.as_str()) {
                    push(
                        kind,
                        path.clone(),
                        "PRESENCE".to_owned(),
                        presence_fingerprint(node, name),
                    )?;
                }
                // Only the success side's `result` gets folded down to a single key.
                if name == "result" && *kind == "successResponse" {
                    // A row's governing fragment is the fully **resolved**
                    // tree. This folded row used to pass an unresolved
                    // node, which made constraint and annotation drift
                    // inside the folded region invisible to this column.
                    //
                    // Mirror-image invariant that must be kept in sync
                    // elsewhere: the fingerprint of the folded
                    // `successResponse .result` row covers the resolved
                    // tree of every result kind, including `inspectResult`,
                    // `projectResult`, and `validateResult`, which sit
                    // outside the version surface. That row turning red is
                    // a **visibility signal** (something moved inside the
                    // resolved tree), not an in-scope verdict; whether the
                    // thing that moved is in scope is decided independently,
                    // not by this row's attribution column. Extra false
                    // alarms here are a deliberate, conservative choice;
                    // narrowing the folded resolution's scope would reopen
                    // the earlier gap where a semantically meaningful
                    // `description` field, buried in that tree, could be
                    // changed without detection — so that scope must not be
                    // narrowed without a corresponding change-control
                    // decision.
                    let mut seen = BTreeSet::new();
                    seen.insert((*kind).to_owned());
                    let resolved = self.resolve_refs(child, &seen)?;
                    push(
                        kind,
                        ".result".to_owned(),
                        "*".to_owned(),
                        value_fingerprint(&resolved, &[], &[]),
                    )?;
                    continue;
                }
                let (mut values, mut presence) = (Vec::new(), Vec::new());
                let mut seen = BTreeSet::new();
                seen.insert((*kind).to_owned());
                self.walk(
                    child,
                    &path,
                    &[],
                    &seen,
                    &mut values,
                    &mut presence,
                    &[],
                    &[],
                )?;
                for (p, variant, constraint) in values {
                    push(kind, p, render(&variant), constraint)?;
                }
                for (p, variant, constraint) in presence {
                    push(kind, p, render_presence(&variant), constraint)?;
                }
            }
        }
        Ok(keys)
    }
}

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap_or_else(|error| {
        panic!("could not read {}: {error}", path.display());
    }))
    .unwrap_or_else(|error| panic!("{} is not valid JSON: {error}", path.display()))
}

/// **All** of the table's rows, keys and their attributions — callers each
/// decide for themselves whether to filter out `schemaExternal` rows.
fn table_rows(table: &Value) -> BTreeMap<Key, (String, String)> {
    table["rows"]
        .as_array()
        .expect("the classification table's rows is not an array")
        .iter()
        .map(|row| {
            (
                Key {
                    kind: row["kind"].as_str().expect("kind").to_owned(),
                    path: row["path"].as_str().expect("path").to_owned(),
                    variant: row["variant"].as_str().expect("variant").to_owned(),
                },
                (
                    row["attribution"].as_str().expect("attribution").to_owned(),
                    row["clause"].as_str().expect("clause").to_owned(),
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_and_keys() -> (Value, BTreeSet<Key>) {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let table = read_json(&root.join("schemas/protocol/v1/surface-classification.json"));
        let walker = Walker::new(&schema).expect("build the walker");
        let keys = walker.keys().expect("enumerate the keys");
        (table, keys)
    }

    /// **No omissions**: every boundary observable the schema enumerates
    /// has a row in the classification table.
    ///
    /// Reverse mutation: deleting any row from the classification table
    /// must turn this test red.
    #[test]
    fn no_boundary_observable_is_missing_from_the_classification_table() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let missing: Vec<&Key> = keys.iter().filter(|key| !rows.contains_key(key)).collect();
        assert!(
            missing.is_empty(),
            "{} boundary observables are missing from the classification table (the attribution enumeration must have no \"unclassified\" value): {:#?}",
            missing.len(),
            &missing[..missing.len().min(12)]
        );
    }

    /// **No orphans**: every row in the classification table corresponds
    /// to a real path in the response schema.
    ///
    /// Reverse mutation: deleting any path from the response schema turns
    /// its row into an orphan, which must turn this test red.
    #[test]
    fn the_classification_table_has_no_orphan_rows() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let orphans: Vec<&Key> = rows
            .keys()
            .filter(|key| key.kind != "schemaExternal" && !keys.contains(*key))
            .collect();
        assert!(
            orphans.is_empty(),
            "{} rows in the classification table no longer correspond to a path in the response schema: {:#?}",
            orphans.len(),
            &orphans[..orphans.len().min(12)]
        );
    }

    /// **Consistent stamping**: the bundle hash the classification table
    /// records matches the build constant.
    #[test]
    fn the_classification_tables_bundle_hash_matches_the_build_constant() {
        let (table, _) = table_and_keys();
        assert_eq!(
            table["protocolSchemaSha256"].as_str().expect("field is missing"),
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
            "the bundle hash recorded in the classification table does not match the build constant"
        );
    }

    /// Every key has **exactly** one attribution, and the `clause` column
    /// points to a real clause.
    ///
    /// An earlier version placed zero constraints on the table itself —
    /// duplicate rows with mutually conflicting attributions, or a
    /// `clause` column naming a clause that does not exist, all passed
    /// every test. "Exactly one attribution" originally had no machine
    /// guard at all.
    #[test]
    fn every_key_has_exactly_one_attribution_and_a_real_clause() {
        let (table, _) = table_and_keys();
        let rows = table["rows"].as_array().expect("rows");
        let mut seen: BTreeMap<Key, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            let key = Key {
                kind: row["kind"].as_str().expect("kind").to_owned(),
                path: row["path"].as_str().expect("path").to_owned(),
                variant: row["variant"].as_str().expect("variant").to_owned(),
            };
            seen.entry(key)
                .or_default()
                .insert(row["attribution"].as_str().expect("attribution").to_owned());
        }
        assert_eq!(
            seen.len(),
            rows.len(),
            "the classification table has duplicate keys — every boundary observable must have exactly one attribution"
        );
        let conflicting: Vec<_> = seen
            .iter()
            .filter(|(_, values)| values.len() > 1)
            .map(|(key, values)| (key.path.clone(), values.clone()))
            .collect();
        assert!(conflicting.is_empty(), "the same key has multiple attributions: {conflicting:#?}");

        // `clause` must point to a clause that genuinely exists; it must not be a free-form string.
        let unknown: Vec<String> = rows
            .iter()
            .map(|row| row["clause"].as_str().expect("clause").to_owned())
            .filter(|clause| {
                // **Prefix-matching escape hatches are closed**: an earlier
                // version accepted anything starting with the component or
                // out-of-surface clause prefixes, so a row could point at a
                // clause that did not exist and every test still passed.
                // Both domains are small, closed sets, so listing them out
                // literally costs almost nothing — and doing so is exactly
                // what this test's own doc comment already claimed.
                !KNOWN_CLAUSES.contains(&clause.as_str())
                    && !COMPONENT_CLAUSES.contains(&clause.as_str())
                    && !OUT_OF_SURFACE_CLAUSES.contains(&clause.as_str())
            })
            .collect();
        assert!(
            unknown.is_empty(),
            "the clause column points to a clause that does not exist: {unknown:#?}"
        );
    }

    /// The attribution enumeration has exactly three classes, with no
    /// "unclassified" value.
    #[test]
    fn every_attribution_value_in_the_classification_table_is_valid() {
        let (table, _) = table_and_keys();
        let bad: Vec<(String, String)> = table_rows(&table)
            .iter()
            .filter(|(_, (attribution, _))| !attribution_is_valid(attribution))
            .map(|(key, (attribution, _))| (key.path.clone(), attribution.clone()))
            .collect();
        assert!(bad.is_empty(), "invalid attribution values: {bad:#?}");
    }

    /// Behavior observable outside the schema is frozen as a literal list
    /// **in this test's own source**.
    ///
    /// Both directions must turn red: the table missing an item (a fourth
    /// item was added but this file was not updated), and the table having
    /// an extra item (this file was updated but the table was not).
    #[test]
    fn schema_external_observables_and_the_frozen_source_list_match_both_ways() {
        let (table, _) = table_and_keys();
        let listed: BTreeSet<String> = table_rows(&table)
            .keys()
            .filter(|key| key.kind == "schemaExternal")
            .map(|key| key.path.clone())
            .collect();
        let frozen: BTreeSet<String> = BOUNDARY_CHANNELS
            .iter()
            .flat_map(|channel| channel.rows.iter().map(|row| (*row).to_owned()))
            .collect();
        assert_eq!(
            listed, frozen,
            "schema-external observables in the table and in the channel registry disagree in one direction or the other; adding a row means editing this file too"
        );
    }

    /// The channel registry's own shape: exactly four channels, each with
    /// exactly one disposition.
    ///
    /// This is **different** from the bidirectional-equality check above:
    /// that one checks the table against the registry; this one checks
    /// that the registry itself has not collapsed into an unendorsed list.
    #[test]
    fn the_boundary_channel_registry_has_exactly_four_channels_each_with_a_disposition() {
        const EXPECTED_CHANNELS: [&str; 4] = ["exit-status", "filesystem", "stderr", "stdout"];
        let names: BTreeSet<&str> = BOUNDARY_CHANNELS.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            BTreeSet::from(EXPECTED_CHANNELS),
            "the channel registry's keys are not the four boundary channels of a single-shot process; adding a channel is a protocol change-control event"
        );
        for channel in BOUNDARY_CHANNELS {
            assert!(
                !channel.rows.is_empty() || !channel.exclusions.is_empty(),
                "channel `{}` has neither table rows nor a named exclusion; every channel must have exactly one disposition",
                channel.name
            );
            for (subject, clause) in channel.exclusions {
                assert!(
                    clause.starts_with("C-"),
                    "channel `{}`'s exclusion `{subject}` has no clause attached",
                    channel.name
                );
            }
        }
    }

    /// The classification table's declared `attributionValues` and the
    /// walker's list of legal values are **equal in both directions**.
    ///
    /// In an earlier version this field was written in exactly one place
    /// (the generator) and read in zero, so it and `attribution_is_valid()`
    /// could drift apart from each other with every test still green. This
    /// is the same mechanism as the bidirectional equality check on the
    /// schema-external list, just applied to a list that check missed.
    /// This test verifies that the **two lists agree**, not that either one
    /// is complete — completeness of the domain itself is a separate
    /// concern, carried by the spec and by review.
    #[test]
    fn the_classification_tables_declared_attribution_values_match_the_walkers_whitelist() {
        let (table, _) = table_and_keys();
        let declared: Vec<String> = table["attributionValues"]
            .as_array()
            .expect("attributionValues")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("an attributionValues entry is not a string")
                    .to_owned()
            })
            .collect();
        let mut expected: Vec<String> = CLOSED_ATTRIBUTIONS
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
        expected.sort();
        expected.push(CHANNEL_FAMILY_LITERAL.to_owned());
        assert_eq!(
            declared, expected,
            "the classification table's attributionValues and the walker's list of legal values disagree in one direction or the other; \
             a change to either list must be matched in the other"
        );
        // Every declared value must actually pass the walker's own check
        // (except for the open-family literal itself, which declares the
        // family rather than being an attribution value).
        for value in &declared {
            if value == CHANNEL_FAMILY_LITERAL {
                continue;
            }
            assert!(
                attribution_is_valid(value),
                "the classification table declares an attribution value the walker does not accept: {value}"
            );
        }
    }

    /// Every value/`PRESENCE` row's `constraintSha256` matches the walker's
    /// own recomputation.
    ///
    /// This closes a blind spot in the path-keyed model: a change to array
    /// cardinality, an enum's value domain, or a `const` value adds or
    /// removes no paths at all, so both the no-omissions and no-orphans
    /// checks stay green, and the one thing that would turn red — the
    /// bundle stamp — can be mechanically recomputed without anyone reading
    /// a single changed field. A per-row fingerprint makes the same change
    /// show up in a diff as **the affected rows**.
    ///
    /// **This enforces visibility, not understanding.** The fingerprints
    /// can be recomputed wholesale by a tool; what this blocks is the
    /// possibility that "not a single row actually changed," while the
    /// duty to understand *why* falls on review. This is an acknowledged,
    /// stated limit, not a claim that the blind spot has been eliminated.
    ///
    /// Incidentally, this test also serves as a cross-language
    /// reconciliation between the Rust walker and a companion Python
    /// implementation: each side computes its own fingerprint, and if the
    /// canonicalization differs by even one byte, this test goes red
    /// immediately.
    #[test]
    fn every_rows_constraint_fingerprint_matches_the_walkers_recomputation() {
        let (table, _) = table_and_keys();
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let walker = Walker::new(&schema).expect("build the walker");
        let computed = walker.keys_with_constraints().expect("enumerate the keys and fingerprints");

        let mut mismatched = Vec::new();
        let mut missing_field = Vec::new();
        let mut unexpected_field = Vec::new();
        for row in table["rows"].as_array().expect("rows") {
            let kind = row["kind"].as_str().expect("kind");
            let declared = row.get("constraintSha256").and_then(Value::as_str);
            if kind == "schemaExternal" {
                // schema-external rows are exempt from this field — what
                // they refer to is not inside the response schema.
                if declared.is_some() {
                    unexpected_field.push(row["path"].as_str().unwrap_or("?").to_owned());
                }
                continue;
            }
            let key = Key {
                kind: kind.to_owned(),
                path: row["path"].as_str().expect("path").to_owned(),
                variant: row["variant"].as_str().expect("variant").to_owned(),
            };
            let Some(declared) = declared else {
                missing_field.push(format!("{} {}", key.kind, key.path));
                continue;
            };
            let expected = computed
                .get(&key)
                .expect("the no-orphans test guarantees this key exists on the schema side");
            if declared != expected {
                mismatched.push(format!(
                    "{} {} [{}]: table has {declared}, recomputed {expected}",
                    key.kind, key.path, key.variant
                ));
            }
        }
        assert!(
            missing_field.is_empty(),
            "the following rows are missing constraintSha256 (every value/PRESENCE row must have one): {missing_field:#?}"
        );
        assert!(
            unexpected_field.is_empty(),
            "schemaExternal rows must not have a constraintSha256: {unexpected_field:#?}"
        );
        assert!(
            mismatched.is_empty(),
            "the following rows' constraint fingerprints do not match the recomputation — the constraint drifted while the path set did not move: {mismatched:#?}"
        );
    }

    /// Every schema keyword **actually used** by the frozen protocol
    /// assets must be recognized by all three of the independent
    /// keyword whitelists that exist for them.
    ///
    /// The same frozen assets are checked against **three mutually
    /// independent keyword whitelists**: this file's `KNOWN_KEYWORDS`, a
    /// companion Python schema module's supported-and-annotation keywords,
    /// and a separate probe enumerator's own `KNOWN_KEYWORDS`. Each of
    /// these can drift and miss a keyword without anyone noticing, until
    /// the day someone actually uses that keyword. That happened once: a
    /// `description` field's presence was asserted to be already covered
    /// by the Rust walker's whitelist, which was true for Rust but false
    /// for Python, and a companion strict-schema checker went red the
    /// moment that was fixed.
    ///
    /// The fix at the time was to add `description` to the Python side —
    /// removing that one named instance. A first review pass found two
    /// more living instances of the same class (`anyOf` and `format`,
    /// known to Rust but not to Python), just not yet used by any asset.
    ///
    /// **The property this test actually establishes, stated honestly**:
    /// "every keyword an asset uses, and that at least one whitelist
    /// recognizes, is recognized by all three." The implementation first
    /// takes the **union** of all three whitelists and intersects it with
    /// the keywords the assets actually use, so a keyword **none of the
    /// three** recognizes never enters the checked set at all — that
    /// residual gap is picked up by a separate gate elsewhere, which
    /// rejects an unsupported schema keyword outright. The two checks'
    /// division of labor is recorded honestly here rather than folded
    /// into one overstated claim.
    ///
    /// This is not "all three lists are identical": that stronger claim
    /// would also flag a whitelist that lists one extra keyword nobody
    /// uses, which is not a defect. The honest limit is that this test
    /// does not guarantee unused keywords agree across all three lists —
    /// only that **turning on a new keyword must turn this test red
    /// first**, which is exactly the red light that was missing the day
    /// the `description` gap was found.
    #[test]
    fn every_keyword_the_frozen_assets_use_is_recognized_by_all_three_whitelists() {
        let root = repository_root();
        // The keywords the assets actually use: every object key inside
        // the two protocol schemas.
        fn collect(node: &Value, used: &mut BTreeSet<String>) {
            match node {
                Value::Object(map) => {
                    for (key, value) in map {
                        // Under `properties`/`$defs` these are **names**, not keywords.
                        if key == "properties" || key == "$defs" {
                            used.insert(key.clone());
                            if let Some(children) = value.as_object() {
                                for child in children.values() {
                                    collect(child, used);
                                }
                            }
                            continue;
                        }
                        used.insert(key.clone());
                        collect(value, used);
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| collect(item, used)),
                _ => {}
            }
        }
        let mut used = BTreeSet::new();
        for asset in [
            "schemas/protocol/v1/request.schema.json",
            "schemas/protocol/v1/response.schema.json",
        ] {
            collect(&read_json(&root.join(asset)), &mut used);
        }
        // Values of `enum`/`const` are not keywords; only object keys are,
        // and no value currently contains a nested object (for example, a
        // `const` pointing at one). Filtering purely by the Rust whitelist
        // would make this test vacuously true, so instead a keyword only
        // counts if it appears in **any** of the three whitelists — their union.
        let rust: BTreeSet<String> = KNOWN_KEYWORDS.iter().map(|k| (*k).to_owned()).collect();
        let python = python_keyword_set(
            &root.join("odf_rs_lab/schema.py"),
            &["_ANNOTATIONS", "_SUPPORTED"],
        );
        let probe = python_keyword_set(
            &root.join("tests/host/support/enumerate_keys_r02.py"),
            &["KNOWN_KEYWORDS"],
        );
        assert!(
            python.len() > 10 && probe.len() > 10,
            "failed to parse a whitelist, rather than the check actually passing"
        );
        let union: BTreeSet<String> = rust
            .union(&python)
            .chain(probe.iter())
            .cloned()
            .collect::<BTreeSet<_>>();
        let used: BTreeSet<String> = used.intersection(&union).cloned().collect();
        for (name, list) in [
            ("Rust walker", &rust),
            ("StrictSchema", &python),
            ("probe enumerator", &probe),
        ] {
            let missing: Vec<&String> = used.difference(list).collect();
            assert!(
                missing.is_empty(),
                "{name}'s whitelist is missing a keyword the frozen assets actually use: {missing:?}"
            );
        }
    }

    /// Extracts the string members of one or more literal set/frozenset
    /// expressions from Python source.
    fn python_keyword_set(path: &Path, names: &[&str]) -> BTreeSet<String> {
        let source = fs::read_to_string(path).expect("read the Python file");
        let mut out = BTreeSet::new();
        for name in names {
            let Some(start) = source.find(&format!("{name} = {{")) else {
                panic!("{}: could not find {name}", path.display());
            };
            let body = &source[start..];
            let end = body.find('}').expect("unclosed set literal");
            for token in body[..end].split('"').skip(1).step_by(2) {
                out.insert(token.to_owned());
            }
        }
        out
    }

    const KNOWN_CLAUSES: [&str; 18] = [
        "C-1",
        "C-2",
        "C-3",
        "C-4",
        "C-5",
        "C-6",
        "C-7",
        "C-8",
        "C-11",
        "C-12",
        "C-13",
        // Adding these two to this list was forced by the check itself:
        // this test went red first, the moment the three rows that needed
        // them landed.
        "C-16",
        "C-17",
        // The attribution of `errorResponse.result.readContractVersion`.
        // This entry was likewise forced by the check: an earlier decision
        // said no new row would be needed, but the no-omissions direction
        // of the walker proved otherwise, and this entry is the correction.
        "ADR-0069 裁決 K-9",
        "§2.1 成分 3",
        // The section of a classification decision that reviewed 88
        // settled rows one by one. An earlier version wrote these 16 rows'
        // `clause` with the two citations in the wrong authority order;
        // the review section is what pointed out that the other document
        // had four problems, not the other way around. The other
        // document's own section is kept in parentheses as its source.
        "裁決 §9（settled 列逐列複核；出處為工單 §3）",
        // The selector row for one specific out-of-scope reason. Adding
        // this to this list was forced the same way: this test went red
        // first, by the same mechanism as the two entries above.
        "C-19",
        // A three-row rename pair. Likewise forced by the check: this test
        // went red first when those three rows landed, naming the missing
        // clause three times over. **This entry was not covered by the
        // closed set considered when that rename was designed** — the
        // probe used at the time reused an existing clause already present
        // in the component-clause list for its row count, so it never
        // touched this list. The actual closed set gained this one
        // additional entry because of the new clause.
        "AQ-2.3",
    ];

    /// The **multiset of row counts** for each `(clause, attribution)`
    /// pair matches the registry defined in this source file.
    ///
    /// A set-to-set comparison cannot see "the same row's two cells
    /// changed together" — an earlier check compared only sets, and
    /// measurement showed the vast majority of rows could drift that way
    /// without detection. Turning the comparison into a multiset, with
    /// each pair's row count pinned down, means any single-row
    /// reclassification must make exactly two pairs' counts differ (or
    /// produce a pair outside the registry), which is red by arithmetic
    /// necessity.
    ///
    /// **The failure message must name the pairs whose counts differ** —
    /// a bare boolean red with no names does not satisfy this requirement.
    ///
    /// The edits that stay green are exactly those that leave the
    /// multiset unchanged: a balanced swap across multiple rows, or
    /// updating the table and this registry together in the same commit.
    /// That is the acknowledged slack in this guarantee, not a leaking
    /// defect; it is guarded instead by diff visibility and by clause-by-
    /// clause review of the registry's diff.
    #[test]
    fn clause_attribution_pairs_row_counts_match_the_source_registry() {
        let (table, _) = table_and_keys();
        let mut in_table: BTreeMap<(String, String), usize> = BTreeMap::new();
        for row in table["rows"].as_array().expect("rows") {
            *in_table
                .entry((
                    row["clause"].as_str().expect("clause").to_owned(),
                    row["attribution"].as_str().expect("attribution").to_owned(),
                ))
                .or_default() += 1;
        }
        let roster: BTreeMap<(String, String), usize> = CLAUSE_ATTRIBUTIONS
            .iter()
            .map(|(clause, attribution, count)| {
                (((*clause).to_owned(), (*attribution).to_owned()), *count)
            })
            .collect();

        let mut differing = Vec::new();
        for key in in_table
            .keys()
            .chain(roster.keys())
            .collect::<BTreeSet<_>>()
        {
            let actual = in_table.get(key).copied().unwrap_or(0);
            let expected = roster.get(key).copied().unwrap_or(0);
            if actual != expected {
                differing.push(format!(
                    "({}, {}): table has {actual} rows, registry expects {expected}",
                    key.0, key.1
                ));
            }
        }
        assert!(
            differing.is_empty(),
            "the row counts for (clause, attribution) pairs do not match CLAUSE_ATTRIBUTIONS — \
             any single-row reclassification must show up here: {differing:#?}"
        );
    }

    /// The keys a container node may carry on itself: whitelisted per
    /// class, pinned, and fail-closed.
    ///
    /// An earlier check blocked `description`/`title` on a container, but
    /// that turned out to cover only the annotation half of the problem:
    /// constraint keywords were equally unprotected, never entering any
    /// fragment. Eight constructions were tried, and every one passed —
    /// including adding a nonexistent property to
    /// `$defs.successResponse.required`, which makes the **success
    /// envelope unsatisfiable** (a protocol where no response can ever
    /// validate, with every gate green). A ninth construction was also
    /// found: flipping a container's `type` — so "constraint keywords"
    /// alone was still missing one live key.
    ///
    /// **fail-closed**: the whitelist is a literal list; a new keyword
    /// added to `KNOWN_KEYWORDS` without an explicit disposition (folded
    /// in, pinned, or forbidden) is automatically disallowed on a
    /// container. The guarantee here is the same as elsewhere in this
    /// file: **guaranteed noisiness, not guaranteed impossibility**.
    ///
    /// **Honest residuals**: the root node's `$schema`/`$id`/`title`
    /// *values* are covered only by the bundle stamp; a dead `$defs` entry
    /// is ruled out entirely by a reachability assertion elsewhere, so
    /// that particular residual category is now empty. The **order** of
    /// `required` is not compared anywhere.
    #[test]
    fn container_nodes_own_keys_are_bound_by_a_per_class_whitelist_and_pinning() {
        // The reachability starting points must literally be the same
        // `ROOT_BRANCHES` constant used to pin the root's branches, so that
        // the root pinning and the reachability starting point cannot
        // drift apart from each other. An earlier version declared this
        // const *inside* one branch of `fn check`, out of scope at the
        // point it was asserted against, so the actual starting point was
        // a **third, separate literal** — while a comment right next to it
        // claimed it was the same one. That claim was falsified by a
        // compiler error.
        //
        // What carries weight here is not the intent of the prose but its
        // **factual claim about the code**: this constant is referenced
        // from outside the function, and both call sites use this same one.
        const ROOT_BRANCHES: [&str; 2] = ["#/$defs/successResponse", "#/$defs/errorResponse"];

        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let mut offenders = Vec::new();
        let mut containers = 0usize;

        const OBJECT_KEYS: [&str; 4] = ["properties", "type", "required", "additionalProperties"];
        const ARRAY_KEYS: [&str; 5] = ["items", "type", "minItems", "maxItems", "uniqueItems"];
        const ROOT_KEYS: [&str; 5] = ["$schema", "$id", "title", "$defs", "oneOf"];

        fn check(
            node: &Value,
            where_: &str,
            is_root: bool,
            count: &mut usize,
            out: &mut Vec<String>,
        ) {
            if let Value::Object(map) = node {
                let structural: Vec<&str> = ["properties", "items", "oneOf", "anyOf", "$ref"]
                    .into_iter()
                    .filter(|key| map.contains_key(*key))
                    .collect();
                if is_root {
                    let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
                    let expected: BTreeSet<&str> = ROOT_KEYS.into_iter().collect();
                    if keys != expected {
                        out.push(format!("{where_}: the root node's key set is not the pinned five: {keys:?}"));
                    }
                    // The root's `oneOf` must be **exactly** the two
                    // envelopes' `$ref` branches.
                    //
                    // **Must not filter, then compare** — an earlier
                    // version pulled out only the branches that had a
                    // `$ref` before comparing, which meant any branch
                    // *without* one was silently dropped, and the
                    // comparison was then vacuously true no matter how
                    // many non-`$ref` branches were added. A construction
                    // that appended a `{"type": "string"}` branch let
                    // **a bare JSON string count as a valid response**,
                    // with every other test still green.
                    //
                    // This also pins each branch's key set to be exactly
                    // `{"$ref"}`. The root's two branches sit at the
                    // **intersection** of the `$ref` exemption below and
                    // being outside the domain `keys()` walks — the one
                    // live escape hatch this fail-closed design would
                    // otherwise have. Pinning them here closes that
                    // intersection without affecting the rest of the
                    // `$ref` exemption.
                    match map.get("oneOf").and_then(Value::as_array) {
                        Some(list) if list.len() == ROOT_BRANCHES.len() => {
                            for (index, branch) in list.iter().enumerate() {
                                let keys: Vec<&str> = branch
                                    .as_object()
                                    .map(|b| b.keys().map(String::as_str).collect())
                                    .unwrap_or_default();
                                if keys != ["$ref"] {
                                    out.push(format!(
                                        "{where_}.oneOf[{index}]: the branch's key set is not exactly \
                                         `{{$ref}}`: {keys:?}"
                                    ));
                                }
                                if branch.get("$ref") != Some(&Value::from(ROOT_BRANCHES[index])) {
                                    out.push(format!(
                                        "{where_}.oneOf[{index}]: $ref is not the pinned \
                                         `{}`: {:?}",
                                        ROOT_BRANCHES[index],
                                        branch.get("$ref")
                                    ));
                                }
                            }
                        }
                        other => out.push(format!(
                            "{where_}: the root's oneOf is not the pinned two envelope branches: {other:?}"
                        )),
                    }
                } else if !structural.is_empty() {
                    *count += 1;
                    if structural.len() != 1 {
                        out.push(format!("{where_}: the container carries more than one structural keyword {structural:?}"));
                    }
                    let allowed: Option<&[&str]> = match structural[0] {
                        "properties" => Some(&OBJECT_KEYS),
                        "items" => Some(&ARRAY_KEYS),
                        "oneOf" | "anyOf" => None,
                        // A `$ref` node: the reason it is exempt here is
                        // **visibility**, not a universal guarantee. A
                        // `$ref` node that `keys()` walks has its sibling
                        // keys fully carried into its row's fragment via
                        // `refSiblings`; the document root's two `oneOf`
                        // branches are `$ref` nodes that `keys()` does not
                        // walk, so this exemption grants them nothing extra
                        // — their own keys are already pinned to exactly
                        // `{$ref}` by the root-node branch above (pinning
                        // is stronger than merely not forbidding).
                        //
                        // An earlier justification for this exemption
                        // relied on a reachability assertion plus the
                        // root's key-set pinning to jointly force "every
                        // reachable `$ref` node is walked" — but those two
                        // machine checks only force **reachability**, never
                        // that a node is actually **walked**, and the
                        // current schema has 17 counterexamples where both
                        // checks stay green while that stronger claim is
                        // false.
                        //
                        // This exemption's soundness now rests instead on
                        // **per-domain fingerprint visibility**. The
                        // current schema's `$ref` nodes fall into three
                        // domains, each with its own covering mechanism:
                        // the ones `keys()` walks, whose sibling keys enter
                        // their row's fragment via `refSiblings`; the ones
                        // that sit inside the folded
                        // `successResponse .result` resolution domain
                        // instead, whose sibling keys enter that row's
                        // `constraintSha256` via `resolve_refs()`'s
                        // `$refSiblings`, so any change there turns that
                        // row red and names it; and the document root's
                        // two branches, whose sibling keys are ruled out
                        // entirely by the pinning above. That these three
                        // domains exhaust the current schema's `$ref` nodes
                        // is a **measured fact**, not a structural
                        // guarantee — verified by constructing a
                        // targeted case for every one of them and checking
                        // each turns red outside the stamp. It does not
                        // automatically stay true after the schema or the
                        // traversal changes; that is the job of the
                        // reachability assertion and a re-testing
                        // obligation elsewhere, and no universal claim
                        // beyond that has been established.
                        _ => Some(&[]),
                    };
                    if structural[0] == "$ref" {
                        // Not forbidden; explicitly allowed by design.
                    } else if let Some(allowed) = allowed {
                        for key in map.keys() {
                            if !allowed.contains(&key.as_str()) {
                                out.push(format!("{where_}: the container must not carry `{key}`"));
                            }
                        }
                        if structural[0] == "properties" {
                            // **Must not assume `type` is a string**: JSON
                            // Schema 2020-12 allows `type` to be an
                            // **array**, and `as_str()` returns `None` for
                            // `["object", "array"]`, so an `if let` guarded
                            // on that would never even enter the branch —
                            // not a judgment of invalid, but no judgment at
                            // all. The requirement is "if `type` is
                            // present it must be `"object"`," and an
                            // array-typed `type` is indeed present. A
                            // construction hitting five different
                            // locations (including both envelopes) stayed
                            // green under the naive check, and a companion
                            // strict-schema checker separately accepts `[]`
                            // for `provenance` after a related fix.
                            // Comparing the whole value directly covers
                            // both the array-typed case and any other JSON type.
                            if let Some(t) = map.get("type") {
                                if t != &Value::from("object") {
                                    out.push(format!("{where_}: object container's type is `{t}`"));
                                }
                            }
                            let names: BTreeSet<&str> = map["properties"]
                                .as_object()
                                .map(|p| p.keys().map(String::as_str).collect())
                                .unwrap_or_default();
                            let required: Vec<&str> = map
                                .get("required")
                                .and_then(Value::as_array)
                                .map(|l| l.iter().filter_map(Value::as_str).collect())
                                .unwrap_or_default();
                            let unique: BTreeSet<&str> = required.iter().copied().collect();
                            if unique.len() != required.len() {
                                out.push(format!("{where_}: required has duplicate members"));
                            }
                            for name in &required {
                                if !names.contains(name) {
                                    out.push(format!(
                                        "{where_}: required contains `{name}`, which is not in properties"
                                    ));
                                }
                            }
                        } else if let Some(t) = map.get("type") {
                            // Same reasoning as above: compare the whole value, do not assume a string.
                            if t != &Value::from("array") {
                                out.push(format!("{where_}: array container's type is `{t}`"));
                            }
                        }
                    } else {
                        // A combinator container: its own key set is exactly that one key.
                        if map.len() != 1 {
                            let keys: Vec<&str> = map.keys().map(String::as_str).collect();
                            out.push(format!("{where_}: combinator container carries extra keys {keys:?}"));
                        }
                    }
                }
                for (key, value) in map {
                    if key == "properties" || key == "$defs" {
                        if let Some(children) = value.as_object() {
                            for (name, child) in children {
                                check(child, &format!("{where_}.{name}"), false, count, out);
                            }
                        }
                    } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                        check(value, &format!("{where_}.{key}"), false, count, out);
                    }
                }
            } else if let Value::Array(items) = node {
                for (index, item) in items.iter().enumerate() {
                    check(item, &format!("{where_}[{index}]"), false, count, out);
                }
            }
        }
        check(&schema, "#", true, &mut containers, &mut offenders);
        // An earlier lower-bound threshold was far looser than reality,
        // loose enough to tolerate a change that cut the traversal by
        // two-thirds without turning red. The per-class census numbers
        // (object, array, combinator, and `$ref` containers) have been
        // frozen and are independently reproducible by a separate census
        // tool outside this test — an earlier review reproduced the same
        // count with its own independently built visitor. The check below
        // was changed from a loose lower bound to an exact **equality**.
        assert_eq!(
            containers, 157,
            "walked {containers} containers, frozen value is 157 — if the scanned domain changed, re-run the census, do not loosen the sentinel"
        );
        assert!(
            offenders.is_empty(),
            "the following container nodes carry a key outside the whitelist or that violates pinning: {offenders:#?}"
        );

        // A full-reachability assertion over `$defs`.
        //
        // The justification for the `$ref` exemption above was rewritten
        // once already, from a **false universal claim** to a narrower,
        // restricted one — and that restricted claim was in turn measured
        // to be false too (17 counterexamples), which is why the exemption
        // is now justified differently: its soundness rests on
        // per-domain fingerprint visibility, not on "everything is walked
        // by `keys()`." This assertion's job within that argument is to
        // rule out the "fell outside the reachable domain" failure class.
        // The boundary this leaves has been measured directly: adding a
        // dead `$defs` leaf that carries only `pattern`, or only
        // `description`, stays **fully green** — a dead leaf with no key
        // that triggers the audit falls into the gap between two other
        // sentinels (an audited-node-count equality and a container-count
        // equality) elsewhere in this file. A control case carrying
        // `const` instead, or a `$ref` container, does turn red in both.
        // If a later change lets a subtree containing a `$ref` fall
        // outside the reachable domain, the restricted exemption claim
        // becomes false again for nodes inside it, with no machine
        // detecting that on its own.
        //
        // So the restricted claim's soundness is **not carried by prose**:
        // starting from the two envelopes pinned at the root, taking the
        // closure along the five structural keywords must cover every
        // entry in `$defs`; anything unreachable turns this assertion red
        // and is named.
        //
        // Recorded honestly: **there is no direct machine reconciliation
        // between the two traversals** — the reachable domain computed
        // here and the domain `keys()` actually walks are two independent
        // implementations, and their agreement is guaranteed by fencing
        // each domain's scope, not by inspecting the code. An earlier
        // justification rested on the claim that "`walk()` folds a
        // `$ref`'s sibling keys," but **folding is not the same as
        // walking**: `walk()` returns immediately once it resolves a
        // `$ref`, with the sibling keys only entering the fingerprint,
        // whereas `collect_refs` here records the `$ref` at that same node
        // and then **continues walking** its `properties`/`items`/`oneOf`/`anyOf`.
        //
        // **Two sources of divergence between the two traversals have been
        // measured** (an earlier "exactly these" characterization missed
        // one of them — the folding case, which existed in the source from
        // the day that characterization was written):
        //
        // First, folding on a `$ref` arm — the case where the same node
        // carries a second structural keyword — turns red on schemas where
        // the walker is otherwise fully green, caught and named by the
        // container check's exactly-one/whitelist assertion above (count-
        // stable constructions confirm this does not depend on either
        // frozen count); the `properties` side is separately named by the
        // closure assertion in `audit()`.
        //
        // Second, a folded row being **skipped** — `keys()` does not call
        // `walk()` for `successResponse`'s `result` property at all, so
        // `$ref` nodes inside that domain are never in the walked set;
        // their sibling keys are instead carried by that folded row's
        // `constraintSha256`.
        //
        // **This note does not claim these two sources are exhaustive** —
        // two earlier characterizations were each found false in turn,
        // both from that same overconfident shape of claim. Soundness now
        // rests on the three-domain fingerprint coverage described above
        // and on this reachability assertion, both of which are machine-
        // enforced and each has its own red path.
        //
        // This is a structural argument about the two implementations'
        // **current** descent arms, covering only the current five
        // structural keywords: any change that adds, removes, or changes a
        // descent key in either traversal **must update the other
        // traversal in the same commit and re-test this divergence
        // class**; violating that lets the false-universal-claim failure
        // recur.
        fn collect_refs(node: &Value, out: &mut Vec<String>) {
            match node {
                Value::Object(map) => {
                    if let Some(Value::String(target)) = map.get("$ref") {
                        if let Some(name) = target.strip_prefix("#/$defs/") {
                            out.push(name.to_owned());
                        }
                    }
                    for (key, value) in map {
                        match key.as_str() {
                            "properties" => {
                                if let Some(children) = value.as_object() {
                                    for child in children.values() {
                                        collect_refs(child, out);
                                    }
                                }
                            }
                            "items" | "oneOf" | "anyOf" => collect_refs(value, out),
                            _ => {}
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        collect_refs(item, out);
                    }
                }
                _ => {}
            }
        }

        let defs = schema["$defs"].as_object().expect("$defs must be an object");
        // The starting points are the exact same literal used to pin the
        // root branches, so the root pinning and the reachable starting
        // points cannot drift apart from each other.
        let mut reached: BTreeSet<String> = BTreeSet::new();
        // The starting points are derived from `ROOT_BRANCHES`, not a
        // third, separate literal.
        let mut pending: Vec<String> = ROOT_BRANCHES
            .iter()
            .map(|target| {
                target
                    .strip_prefix("#/$defs/")
                    .expect("every entry in `ROOT_BRANCHES` must have the form `#/$defs/`")
                    .to_owned()
            })
            .collect();
        // If a starting point named something that does not exist in
        // `$defs`, an earlier version's lookup returned `None` and
        // **silently skipped it** — meaning adding any nonexistent name to
        // the starting points would turn off this whole assertion, with
        // every other test still green.
        //
        // **This assertion is a live guard whose red path has been tested
        // and preserved as evidence**: renaming the `$defs` key
        // `errorResponse` to `errorResponseZZ`, without touching the root
        // `oneOf`'s `$ref` string, leaves both the root pinning and the
        // container-count check green, and this assertion is the first to
        // fire and name the culprit. (An earlier summary claimed this
        // assertion was unreachable — that every path to it was blocked by
        // an earlier assertion — but that universal claim was drawn from
        // only two samples and was later falsified by this exact
        // construction and corrected.) Re-testing the three paths that
        // really are blocked confirmed them: two are blocked by the root
        // `oneOf`'s pinning under a shared literal, and "removing a
        // `$defs` entry the root branches point to" is blocked by the
        // container-count equality — the shared literal rules out "change
        // the starting point without also changing the root," but "change
        // a `$defs` key without touching the starting point" is a
        // different case, not ruled out by that, and this assertion is the
        // first thing to catch it.
        for name in &pending {
            assert!(
                defs.contains_key(name),
                "reachable starting point `{name}` is not in `$defs` — the starting points and the schema have drifted apart from each other"
            );
        }
        while let Some(name) = pending.pop() {
            if !reached.insert(name.clone()) {
                continue;
            }
            if let Some(definition) = defs.get(&name) {
                let mut found = Vec::new();
                collect_refs(definition, &mut found);
                pending.extend(found);
            }
        }
        let dead: Vec<&str> = defs
            .keys()
            .map(String::as_str)
            .filter(|name| !reached.contains(*name))
            .collect();
        assert!(
            dead.is_empty(),
            "the following `$defs` entries are unreachable from either envelope: {dead:?} — \
             a dead `$defs` entry would let the restricted `$ref`-exemption claim silently become false; \
             to keep a deliberately dead entry, exempt it explicitly first, do not leave it in place unexplained"
        );
    }

    /// A container object node, other than the document root, must not
    /// carry `description`/`title`.
    ///
    /// **This check is subsumed by the more general per-class whitelist
    /// above**, which already closes off a container's own keys entirely.
    /// It is kept anyway, deliberately redundant, as a dedicated red-light
    /// message for the annotation half specifically.
    ///
    /// The gap this closes: a container node's own annotation keywords
    /// never entered any row's fragment, so they could be changed with
    /// every test staying green. The blind spot turned out to be wider
    /// than just the envelope layer (equivalent constructions elsewhere in
    /// the schema stayed green too), so a fix scoped only to the envelope
    /// layer would itself have been narrower than the gap it claimed to close.
    ///
    /// The chosen fix is to **forbid the carrier outright**: do not let
    /// semantic content live somewhere invisible. Carrying real semantics
    /// at the container layer requires first extending the visibility
    /// mechanism (for example, folding it into an ancestor) through an
    /// explicit change-control decision — text must never be placed there
    /// first and justified after the fact; this check makes that
    /// requirement unavoidably noisy. The current schema has zero
    /// instances, so this lands without turning anything red.
    #[test]
    fn container_nodes_must_not_carry_an_annotation_keyword() {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let mut offenders = Vec::new();

        fn visit(node: &Value, where_: &str, is_root: bool, out: &mut Vec<String>) {
            if let Value::Object(map) = node {
                let container = ["properties", "items", "oneOf", "anyOf", "$ref"]
                    .iter()
                    .any(|key| map.contains_key(*key));
                if container && !is_root {
                    for annotation in ["description", "title"] {
                        if map.contains_key(annotation) {
                            out.push(format!("{where_}: container node carries `{annotation}`"));
                        }
                    }
                }
                for (key, value) in map {
                    if key == "properties" || key == "$defs" {
                        if let Some(children) = value.as_object() {
                            for (name, child) in children {
                                visit(child, &format!("{where_}.{name}"), false, out);
                            }
                        }
                    } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                        visit(value, &format!("{where_}.{key}"), false, out);
                    }
                }
            } else if let Value::Array(items) = node {
                for (index, item) in items.iter().enumerate() {
                    visit(item, &format!("{where_}[{index}]"), false, out);
                }
            }
        }
        visit(&schema, "#", true, &mut offenders);
        assert!(
            offenders.is_empty(),
            "the following container nodes carry an annotation keyword — its text enters no row's fragment, so changing it would stay green: {offenders:#?}"
        );
    }

    /// The component and out-of-scope-reason `clause` domains are closed
    /// sets, listed out one by one — **not matched by prefix**.
    ///
    /// An earlier version matched by prefix, so a row could point at a
    /// component or out-of-scope reason that did not exist and every test
    /// still passed — even though that same test's own doc comment already
    /// claimed clauses "must not be a free-form string."
    const COMPONENT_CLAUSES: [&str; 5] = [
        "§2.1 成分 1",
        "§2.1 成分 2",
        "§2.1 成分 3",
        "§2.1 成分 4",
        "§2.1 成分 5",
    ];
    const OUT_OF_SURFACE_CLAUSES: [&str; 6] = [
        "§2.3 (a)",
        "§2.3 (b)",
        "§2.3 (c)",
        "§2.3 (d)",
        "§2.3 (d′)",
        "§2.3 (d″)",
    ];

    /// The channel names that actually appear in the classification table
    /// and the roster in this source file are **equal in both directions**.
    ///
    /// This is **deliberately kept separate** from `attribution_is_valid()`'s
    /// open-family shape check: shape validity (non-empty after the
    /// `channel:` prefix) and roster membership are two independent
    /// assertions. The former lets a change-control decision open a new
    /// channel; the latter makes every name that is actually used go
    /// through a source diff and a clause citation — the same thing
    /// `KNOWN_CLAUSES` does for the `clause` column.
    ///
    /// This blocks **typos** and **new channels introduced without a
    /// clause**: both passed every test before this check existed.
    #[test]
    fn channel_names_in_the_table_and_the_source_roster_match_both_ways() {
        let (table, _) = table_and_keys();
        let in_table: BTreeSet<String> = table["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .filter_map(|row| {
                row["attribution"]
                    .as_str()
                    .expect("attribution")
                    .strip_prefix("channel:")
                    .map(str::to_owned)
            })
            .collect();
        let roster: BTreeSet<String> = KNOWN_CHANNELS
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        assert_eq!(
            in_table, roster,
            "channel names in the classification table and in KNOWN_CHANNELS disagree in one direction or the other; \
             adding or renaming a channel name must update this test's source in the same commit"
        );
        // The clause note is only checked for being non-empty, so it could
        // be written as any string at all. The roster's value comes from
        // every entry being able to **point to a real source**; "non-
        // empty" falls well short of that claim. Clause names are checked
        // against the existing `KNOWN_CLAUSES` domain.
        for (name, clause) in KNOWN_CHANNELS {
            assert!(!name.is_empty(), "a roster entry has an empty channel name");
            for cited in clause.split('／') {
                assert!(
                    KNOWN_CLAUSES.contains(&cited)
                        || COMPONENT_CLAUSES.contains(&cited)
                        || OUT_OF_SURFACE_CLAUSES.contains(&cited),
                    "roster entry `{name}`'s clause note `{cited}` is not a real clause"
                );
            }
        }
    }

    /// Every declared attribution value must have at least one row;
    /// declaring a class with zero members must not be possible.
    ///
    /// A bidirectional-equality check between the table and the walker's
    /// whitelist is **necessary but not sufficient**: it verifies the two
    /// lists agree, not that any given value actually has members. This is
    /// not a hypothetical gap — one attribution value was declared with
    /// zero rows well before this check existed, coexisting happily with
    /// that equality check passing. The only practical effect of an empty
    /// class is to leave an observable's attribution stuck in prose
    /// instead of in the table, and "the shape is reserved for future use"
    /// does not pre-authorize anything.
    ///
    /// Attack construction: add a value with no rows to **both** the
    /// table's `attributionValues` and the walker's whitelist at the same
    /// time — the bidirectional-equality check stays green (the two lists
    /// still agree), while this check goes red. The two mechanisms are
    /// deliberately redundant.
    #[test]
    fn every_declared_attribution_value_has_at_least_one_row() {
        let (table, _) = table_and_keys();
        let used: BTreeSet<&str> = table["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| row["attribution"].as_str().expect("attribution"))
            .collect();
        let empty: Vec<&str> = table["attributionValues"]
            .as_array()
            .expect("attributionValues")
            .iter()
            .map(|value| value.as_str().expect("an attributionValues entry is not a string"))
            .filter(|value| *value != CHANNEL_FAMILY_LITERAL)
            .filter(|value| !used.contains(value))
            .collect();
        assert!(
            empty.is_empty(),
            "the following attribution values are declared with zero rows, which is not allowed: {empty:#?}"
        );
    }

    /// Every non-`required` property must have a `PRESENCE` row.
    ///
    /// This is **mechanically forced** by the walker's `required` set
    /// difference, not left to someone remembering to add it.
    #[test]
    fn every_optional_property_has_a_presence_row() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let expected: BTreeSet<&Key> = keys
            .iter()
            .filter(|key| key.variant.starts_with("PRESENCE"))
            .collect();
        assert!(
            !expected.is_empty(),
            "the walker did not enumerate a single PRESENCE row — the required-set difference is broken, and this test would pass vacuously"
        );
        let missing: Vec<&&Key> = expected
            .iter()
            .filter(|key| !rows.contains_key(**key))
            .collect();
        assert!(missing.is_empty(), "missing presence rows: {missing:#?}");
    }

    /// The closure requirement is asserted by this walker itself,
    /// **covering the whole document**, and does not inherit it from any
    /// external checker.
    ///
    /// This test does **not** share a traversal with the other checks in
    /// this module. `keys()` only walks what the version surface reaches;
    /// hanging the closure assertion off it would shrink the assertion's
    /// domain down to the enumeration's domain — an earlier version
    /// covered only 38 of 49 `$defs` entries this way, and three
    /// `uniqueItems` keywords inside `$defs.capabilities` were never seen at all.
    #[test]
    fn the_closure_requirement_over_the_whole_response_schema_is_self_asserted() {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let walker = Walker::new(&schema).expect("build the walker");
        let audited = walker
            .audit_document(&schema)
            .expect("response schema failed the closure/combinator assertion");
        let defs = schema["$defs"].as_object().expect("$defs").len();
        // A bare `> defs` lower bound was, once again, far looser than
        // reality. That invariant is kept (the traversal must visit more
        // nodes than `$defs` has entries) alongside an exact-**equality**
        // pinning — deliberately both: the former states the intent, the
        // latter is what actually blocks a change that shrinks the
        // traversal. A change to the frozen value means re-running the
        // census and updating it here.
        assert!(
            audited > defs,
            "only audited {audited} nodes, but $defs has {defs} — the traversal does not cover the whole document"
        );
        assert_eq!(
            audited, 330,
            "audited {audited} nodes, frozen value is 330 — if the traversal's domain changed, re-run the census, do not loosen the sentinel"
        );
    }
}
