# Architecture

This document describes how the three crates and their internal modules
fit together, what each major module in `odf-core` is responsible for,
the boundary `odf-relaxng` keeps around its underlying parsing engine,
and the design properties the code enforces (and where).

## Crate layering

```
odf-tool  ──depends on──>  odf-core  ──depends on──>  odf-relaxng
```

This is a strict, one-directional path dependency chain (see each crate's
`Cargo.toml`):

- `odf-relaxng` has no path dependency on either of the other two crates.
  It is the leaf of the workspace.
- `odf-core` depends on `odf-relaxng`. Within `odf-core`, the dependency
  on `odf-relaxng` is isolated to a single production module,
  `validation.rs` (two other modules, `foreign_content.rs` and
  `projection.rs`, reference `odf-relaxng` types only inside their
  `#[cfg(test)]` test modules).
- `odf-tool` depends on `odf-core`'s public API (re-exported from
  `crates/odf-core/src/lib.rs`) and adds its own top layer: a CLI
  (`main.rs`) and a fixed JSON protocol (`protocol.rs` and
  `protocol/engine.rs`, described in [`docs/protocol.md`](docs/protocol.md)).

All three crates set `unsafe_code = "forbid"` in their `[lints.rust]`
table (`odf-relaxng` additionally has `#![forbid(unsafe_code)]` at the
crate root), so none of them may contain `unsafe` blocks.

## `odf-core` module map

Within `odf-core`, tracing each module's own `use crate::...` statements
gives a layering from low-level primitives up to the orchestration layer
that the protocol calls into:

**Base types** (depend on little or nothing else in the crate):

- **`diagnostic`** — `Diagnostic` and `PackageError`, the crate-wide
  error/diagnostic type. Every other module reports failures through
  this type; it is designed to be parsed stably by callers without
  leaking a host path or document content.
- **`limits`** — `ResourceLimits` (the fixed `default-v1`
  resource profile: byte, entry-count, XML-depth, and time limits) and
  `ExecutionControl` (deadline and cancellation checking). See
  [`docs/protocol.md`](docs/protocol.md) for the concrete values.
- **`request_path`** — `RequestPath`, which parses and rejects a
  caller-supplied path string before it is used for any file access.
- **`validation_diagnostic`** — the public validation report/diagnostic
  types (`ValidationCode`, `ValidationDiagnostic`,
  `PackageValidationReport`, ...) and their fixed sort order.

**Package, ZIP, and manifest handling:**

- **`zipraw`** — an independent, from-scratch reader of a ZIP archive's
  end-of-central-directory, central directory, and local headers, used
  to cross-check the results the `zip` crate's own decoder produces.
- **`manifest`** — parses and validates `META-INF/manifest.xml` with a
  bounded, namespace-aware `quick-xml` reader (fixed depth and namespace
  declaration limits).
- **`inspect`** — combines `zipraw` and `manifest` (plus the `zip` crate
  for decompression) into `inspect_package()`, producing a structural
  `InspectReport` for a package without requiring it to be schema-valid.
- **`workspace`** — `Workspace` and `SourceIdentity`: opens a trusted
  root directory once, then resolves every further path through
  descriptor-relative lookups confined to that root (see "Workspace-relative
  path handling" below).
- **`publish`** — low-level atomic, no-replace publish of a produced
  output file (stage, `fsync`, `renameat` with no-replace semantics,
  clean up on failure).
- **`roundtrip`** — `round_trip_package()`: rewrites one XML part of a
  package and asserts that every other ZIP entry is preserved
  byte-for-byte.

**XML handling:**

- **`xml`** — namespace-aware XML preflight scanning (`quick-xml`, for
  read-only safety pre-scans) and XML mutation/serialization built on an
  `xot` document tree. Per the crate's own top-level doc comment, any XML
  stream that is *mutated* must be serialized by the `xot` tree
  serializer; `quick-xml` is used only for read-only pre-scans and
  independent comparison.
- **`semantic_compare`** — an independent, `quick-xml`-based semantic
  diff between two XML documents (element/attribute/text equivalence,
  modulo an expected, declared delta), used to check that a mutation
  changed only what it claimed to change.
- **`foreign_content`** — filters non-ODF-namespace elements and
  attributes for the `extended-odf` conformance profile.

**Validation:**

- **`validation`** — orchestrates schema-version/profile routing and
  calls into `odf-relaxng` to validate a package's parts, assembling the
  public `PackageValidationReport`.

**Read-only projection:**

- **`projection`** — `project_text_document()`: projects an ODT
  document's `content.xml` + `styles.xml` into an ordered node outline,
  with a flattened, resolved computed style and per-property provenance
  attached to each node. Read-only; used by the protocol's `project`
  action. Its `tables` submodule (`read_text_tables()`) shares the
  projection's parsing and style resolution to lay every table of a text
  document out as a logical grid, for the protocol's `tables` action.

**Mutating operations:**

- **`operations`** — the XML-layer mutations for the three original
  "representative" production operations (`replace_text_block`,
  `set_cell_range_values`, `replace_text_frame_text`): parse target and
  precondition, mutate, and report.
- **`style_operations`** — the XML-layer mutations for the four style
  operations (`set_style_properties`, `create_paragraph_style`,
  `reanchor_paragraph_style`, `set_page_layout_properties`).
- **`repair`** — the XML-layer mechanics for `repair` operations. Per its
  own doc comment, the difference from `operations`/`style_operations` is
  one of *contract*, not mechanism: a repair operation additionally
  declares a measurable metric and declares which parts it may rewrite.

**Orchestration:**

- **`package_update`** — the top of the module graph. Ties together
  `inspect`, `operations`/`style_operations`/`repair`, `projection`,
  `roundtrip`, `semantic_compare`, `validation`, `workspace`, `xml`, and
  `publish` into the full validated pipelines the protocol calls:
  read → mutate → re-validate → (for `repair`) measure its declared
  metric and check preservation → publish.

## The `odf-relaxng` boundary

`odf-relaxng` wraps a third-party RelaxNG engine (`oxixml-relaxng`) and
uses `quick-xml` internally for its own chunked XML scans, plus `zip` and
`quick-xml` in its dev-dependencies for tests. Its public API
(`crates/odf-relaxng/src/lib.rs`) exports only:

- `AdapterError`, `DiagnosticCategory`, `DiagnosticCode`, `Severity`,
  `SourcePosition`, `ValidationDiagnostic` (from `diagnostic.rs`)
- `SCHEMA_LOCK_REVISION`, `SCHEMA_LOCK_SHA256`, `SchemaAssetIdentity`,
  `SchemaCatalog` (from `schema_lock.rs`)
- `OdfVersion`, `SchemaRole`, `XmlPart` (from `types.rs`)
- `OdfSchema`, `ValidationReport` (from `validator.rs`)

None of these types, and no public function signature in the crate,
exposes `oxixml_relaxng::*`, `xot::*`, `quick_xml::*`, or `zip::*` types
(`xot` is not even a dependency of `odf-relaxng` — only `odf-core` depends
on it). Concretely, `OdfSchema` holds its compiled `oxixml_relaxng::RelaxNg`
engine as a **private** field, and its doc comment states the intent
directly: "the underlying engine type stays private." `OdfSchema::validate()`
takes a local `XmlPart` and a `&str` and returns
`Result<ValidationReport, AdapterError>` — every type in that signature is
defined in this crate.

## Design properties and where they are enforced

| Property | Enforced in |
| --- | --- |
| **Fail-closed behaviour** — an input that is malformed, ambiguous, or outside a declared contract is rejected rather than guessed at | `crates/odf-core/src/operations.rs`, `style_operations.rs`, `repair.rs`, `projection.rs`, `xml.rs`; `crates/odf-relaxng/src/diagnostic.rs`; `crates/odf-tool/src/protocol/engine.rs`. For example, the protocol's `valid_operation_request()`/`valid_repair_operation_request()` (`crates/odf-tool/src/protocol.rs`) accept only an exact, closed list of `(name, version)` pairs and reject everything else, including every earlier version of an operation. |
| **Resource limits** — fixed, non-configurable byte, entry-count, XML-depth/attribute/name, request/response, and wall-clock limits | `crates/odf-core/src/limits.rs` defines `ResourceLimits` and `ExecutionControl`; `xml.rs`, `inspect.rs`, `manifest.rs`, and `validation.rs` enforce the individual boundaries and report a `LIMIT_*`/`XML_LIMIT_*` code on the ones they exceed (see [`docs/protocol.md`](docs/protocol.md) for the full table). |
| **Workspace-relative path handling** — a caller only ever supplies a path relative to a trusted root; that root itself is never caller-controlled | `crates/odf-core/src/request_path.rs` (`RequestPath::parse` rejects absolute paths, `.`/`..` components, embedded NUL/`\`/`:`, and overlong paths/components) together with `crates/odf-core/src/workspace.rs` (`Workspace::open`/`open_source` resolve every path with `openat2` under `ResolveFlags::BENEATH \| NO_SYMLINKS \| NO_MAGICLINKS`, and additionally reject non-regular files and hard-linked sources). `odf-tool`'s CLI and protocol layer (`crates/odf-tool/src/main.rs`, `crates/odf-tool/src/protocol/engine.rs`) never open a file except through this pair. |
| **Deterministic output** — the same input and operation produce the same output bytes | `crates/odf-core/src/package_update.rs` copies every ZIP entry it does not mutate with `raw_copy_file()` (the compressed bytes are copied as-is, not decompressed and re-encoded), and `crates/odf-core/src/roundtrip.rs` asserts byte-for-byte equality of every such entry between source and output; the mutated XML part is always serialized through the single, fixed `xot` tree serializer in `crates/odf-core/src/xml.rs` (with a fixed `TOKEN_PARAMETERS`), never through a path that could vary run to run. The protocol's canonical plan hashing (`crates/odf-tool/src/protocol/canonical.rs`, an RFC 8785–style canonical JSON serializer with sorted object keys) depends on the same operation producing the same canonical request bytes for its plan/commit hash check to be meaningful. |
| **`unsafe_code = "forbid"`** | The `[lints.rust]` table in each crate's `Cargo.toml` (`odf-core`, `odf-relaxng`, `odf-tool`); `odf-relaxng` additionally has `#![forbid(unsafe_code)]` in `crates/odf-relaxng/src/lib.rs`. |

## `odf-tool`'s own layers

`crates/odf-tool/src/main.rs` implements the CLI subcommands
(`inspect`, `validate`, `round-trip`, `protocol`, plus two
feature-gated diagnostic subcommands) directly against `odf-core`'s
public functions. `crates/odf-tool/src/protocol.rs` defines the request
and error types, the closed `ProtocolCode` enum, and asset-integrity
verification (`verify_assets()`); `crates/odf-tool/src/protocol/engine.rs`
implements the six protocol actions (`inspect`, `project`, `validate`,
`apply`, `repair`, `tables`) on top of `odf-core`; `crates/odf-tool/src/protocol/canonical.rs`
implements the canonical-JSON hashing used for the `apply`/`repair`
plan-then-commit flow. `crates/odf-tool/build.rs` computes the SHA-256 of
every pinned schema/registry asset at build time and embeds them as
`env!` constants, which `verify_assets()` re-checks against the files on
disk at every invocation.
