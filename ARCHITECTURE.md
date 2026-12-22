# Architecture

This document describes how the workspace's nine crates and their
modules fit together, what each major module is responsible for, the
boundary `odf-relaxng` keeps around its underlying parsing engine, and
the design properties the code enforces (and where).

## Crate layering

```
odf-tool
  └─> odf-core
        ├─> odf-validation ─> odf-xml, odf-package, odf-relaxng
        ├─> odf-projection ─> odf-xml, odf-package
        ├─> odf-xml ────────> odf-package
        └─> odf-package

odfvalidator-capi
  └─> odfvalidator ─> odf-validation, odf-relaxng, odf-xml, odf-package
```

Path dependencies point one way only, from the front end down to the
leaves (see each crate's `Cargo.toml`):

- `odf-package` and `odf-relaxng` have no path dependency on any other
  workspace crate. They are the leaves of the workspace.
- `odf-xml` depends on `odf-package`.
- `odf-validation` depends on `odf-package`, `odf-xml`, and
  `odf-relaxng`. The production dependency on `odf-relaxng` is
  `validation.rs`; `foreign_content.rs` references `odf-relaxng` types
  only inside its `#[cfg(test)]` test module.
- `odf-projection` depends on `odf-package` and `odf-xml`; it has
  `odf-relaxng` only as a dev-dependency, for its tests.
- `odf-core` depends on `odf-package`, `odf-xml`, `odf-validation`, and
  `odf-projection`, and re-exports their modules from
  `crates/odf-core/src/lib.rs` at their `odf_core::` paths
  (`odf_core::diagnostic`, `odf_core::xml`, `odf_core::validation`,
  `odf_core::projection`, ...). Its `Cargo.toml` also lists
  `odf-relaxng`, although none of its own modules reference it.
- `odf-tool` depends on `odf-core`'s public API (including those
  re-exports) and adds its own top layer: a CLI (`main.rs`) and a fixed
  JSON protocol (`protocol.rs` and `protocol/engine.rs`, described in
  [`docs/protocol.md`](docs/protocol.md)).
- `odfvalidator` depends on `odf-package`, `odf-xml`, `odf-relaxng` and
  `odf-validation`. It is the entry point of the odfvalidator product:
  `conformance_report` checks a file named by path against the OpenDocument
  specification with the schemas embedded by `odf-relaxng`. It does not call
  `validate_package` or `inspect_package`; it assembles the raw ZIP reader,
  the manifest reader, the XML preflight, the foreign-content filter and the
  RELAX NG adapter itself, and its `disposition` module classifies every code
  they can return.
- `odfvalidator-capi` depends on `odfvalidator` only and holds no code that
  opens or reads a document. It is the product's C ABI: a static library
  plus the hand-written header `crates/odfvalidator-capi/include/odfvalidator.h`.
- No other workspace crate depends on `odfvalidator` or
  `odfvalidator-capi`; `odf-core` and `odf-tool` do not see them.

`odf-package`, `odf-xml`, `odf-relaxng`, `odf-validation`,
`odf-projection`, `odfvalidator`, and `odfvalidator-capi` must also build
for `x86_64-pc-windows-msvc`;
`scripts/check.sh` runs a `cargo check` of them for that target.
`odf-core` and `odf-tool` do not build for Windows (`workspace.rs` uses
`openat2` through `rustix`).

Every crate except `odfvalidator-capi` sets `unsafe_code = "forbid"` in
its `[lints.rust]` table (`odf-relaxng` additionally has
`#![forbid(unsafe_code)]` at the crate root), so none of them may contain
`unsafe` blocks. `odfvalidator-capi` is the FFI boundary and the one
exemption; the rule that comes with it is in
[`CONTRIBUTING.md`](CONTRIBUTING.md#code-conventions).

## Module map

Tracing each module's own `use crate::...` statements gives a layering
from low-level primitives up to the orchestration layer that the protocol
calls into. Each module is tagged with the crate it lives in. `odf-core`
re-exports the modules of the other crates, so every public module below
is reachable as `odf_core::<module>`.

**Base types** (depend on little or nothing else):

- **`diagnostic`** (`odf-package`) — `Diagnostic` and `PackageError`, the
  workspace-wide error/diagnostic type. Every other module reports failures through
  this type; it is designed to be parsed stably by callers without
  leaking a host path or document content.
- **`limits`** (`odf-package`) — `ResourceLimits` (the fixed `default-v1`
  resource profile: byte, entry-count, XML-depth, and time limits) and
  `ExecutionControl` (deadline and cancellation checking). See
  [`docs/protocol.md`](docs/protocol.md) for the concrete values.
- **`request_path`** (`odf-core`) — `RequestPath`, which parses and rejects a
  caller-supplied path string before it is used for any file access.
- **`validation_diagnostic`** (`odf-validation`) — the public validation report/diagnostic
  types (`ValidationCode`, `ValidationDiagnostic`,
  `PackageValidationReport`, ...) and their fixed sort order.

**Package, ZIP, and manifest handling:**

- **`zipraw`** (`odf-package`) — an independent, from-scratch reader of a ZIP archive's
  end-of-central-directory, central directory, and local headers, used
  to cross-check the results the `zip` crate's own decoder produces. A
  separate entry point, used by `odfvalidator` only, also reads ZIP64 and
  three header forms other writers produce; everything that may rewrite a
  package refuses them.
- **`manifest`** (`odf-package`) — parses and validates `META-INF/manifest.xml` with a
  bounded, namespace-aware `quick-xml` reader (fixed depth and namespace
  declaration limits).
- **`inspect`** (`odf-package`) — combines `zipraw` and `manifest` (plus the `zip` crate
  for decompression) into `inspect_package()`, producing a structural
  `InspectReport` for a package without requiring it to be schema-valid.
- **`workspace`** (`odf-core`) — `Workspace` and `SourceIdentity`: opens a trusted
  root directory once, then resolves every further path through
  descriptor-relative lookups confined to that root (see "Workspace-relative
  path handling" below).
- **`publish`** (`odf-core`) — low-level atomic, no-replace publish of a produced
  output file (stage, `fsync`, `renameat` with no-replace semantics,
  clean up on failure).
- **`roundtrip`** (`odf-core`) — `round_trip_package()`: rewrites one XML part of a
  package and asserts that every other ZIP entry is preserved
  byte-for-byte.

**XML handling:**

- **`xml`** (`odf-xml`) — namespace-aware XML preflight scanning
  (`quick-xml`, for read-only safety pre-scans) and XML
  mutation/serialization built on an `xot` document tree. Per the
  top-level doc comments of `odf-xml` and `odf-core`, any XML
  stream that is *mutated* must be serialized by the `xot` tree
  serializer; `quick-xml` is used only for read-only pre-scans and
  independent comparison.
- **`semantic_compare`** (`odf-core`) — an independent, `quick-xml`-based semantic
  diff between two XML documents (element/attribute/text equivalence,
  modulo an expected, declared delta), used to check that a mutation
  changed only what it claimed to change.
- **`foreign_content`** (`odf-validation`) — filters non-ODF-namespace elements and
  attributes for the `extended-odf` conformance profile. The native
  conformance report uses its second rule set, `filter_as_odf_toolkit`.

**Validation:**

- **`validation`** (`odf-validation`) — orchestrates schema-version/profile routing and
  calls into `odf-relaxng` to validate a package's parts, assembling the
  public `PackageValidationReport`.

**Read-only projection:**

- **`projection`** (`odf-projection`) — `project_text_document()`: projects an ODT
  document's `content.xml` + `styles.xml` into an ordered node outline,
  with a flattened, resolved computed style and per-property provenance
  attached to each node. Read-only; used by the protocol's `project`
  action. Its `tables` submodule (`read_text_tables()`) shares the
  projection's parsing and style resolution to lay every table of a text
  document out as a logical grid, for the protocol's `tables` action.

**Mutating operations:**

- **`operations`** (`odf-core`) — the XML-layer mutations for the three original
  "representative" production operations (`replace_text_block`,
  `set_cell_range_values`, `replace_text_frame_text`): parse target and
  precondition, mutate, and report.
- **`style_operations`** (`odf-core`) — the XML-layer mutations for the four style
  operations (`set_style_properties`, `create_paragraph_style`,
  `reanchor_paragraph_style`, `set_page_layout_properties`).
- **`repair`** (`odf-core`) — the XML-layer mechanics for `repair` operations. Per its
  own doc comment, the difference from `operations`/`style_operations` is
  one of *contract*, not mechanism: a repair operation additionally
  declares a measurable metric and declares which parts it may rewrite.

**Orchestration:**

- **`package_update`** (`odf-core`) — the top of the module graph. Ties together
  `inspect`, `operations`/`style_operations`/`repair`, `projection`,
  `roundtrip`, `semantic_compare`, `validation`, `workspace`, `xml`, and
  `publish` into the full validated pipelines the protocol calls:
  read → mutate → re-validate → (for `repair`) measure its declared
  metric and check preservation → publish.

## Native schema selection

`OdfVersion::ALL` is what `odf-tool` and the editing gate accept: ODF 1.1
to 1.4. `OdfVersion::WITH_SCHEMAS` adds ODF 1.0, which only the native
conformance report selects, by declaration or by force.

The native report follows the ODF Toolkit validator in two places where
that validator is not the schemas' plain reading. It compiles the locked
schemas with `InstantRules::ShapeOnly`: `date`, `time` and `dateTime` are
checked by shape, without ranges. And it filters foreign content with that
validator's namespace list, in which animations, MathML and names in no
namespace are foreign. `odf-tool` keeps the XSD types and the namespaces of
the schemas.

The native conformance report reads formula `content.xml` through the same
bounded XML preflight as an office document. Its root belongs to MathML
and does not supply an ODF version. The W3C MathML 3 grammar is shared by
all package versions. The compiler sees only the locked entry point and
its verified sibling includes. Other parts retain their ODF routing.
Legacy `x-` formula entries keep the warning. A directory declared both as
a formula and another document type is read once and checked against both
schemas. Only the ODF document check filters foreign content.

For ODF 1.2 and later the package version selects a signature grammar
(capped at 1.4). Every file under `META-INF/` whose basename contains
`signatures` goes through the bounded XML reader and the unfiltered
grammar. Older packages retain the warning. Signature validity, trust
and reference resolution are outside this structural check.

## The `odf-relaxng` boundary

`odf-relaxng` wraps a third-party RelaxNG engine (`relaxng`, from
relaxng-rust, pinned to a git revision: see
`third-party/licenses/crates/relaxng-0.1.0/UPSTREAM-SOURCE.json`) and uses
`quick-xml` internally for its own XML scans, plus `zip` and `quick-xml` in
its dev-dependencies for tests. Its public API
(`crates/odf-relaxng/src/lib.rs`) exports only:

- `AdapterError`, `DiagnosticCategory`, `DiagnosticCode`, `Severity`,
  `SourcePosition`, `ValidationDiagnostic`, and the five `ENGINE_LIMIT_*`
  causes (from `diagnostic.rs`)
- `SCHEMA_LOCK_REVISION`, `SCHEMA_LOCK_SHA256`, `SchemaAssetIdentity`,
  `SchemaCatalog` (from `schema_lock.rs`)
- `OdfVersion`, `SchemaRole`, `XmlPart` (from `types.rs`)
- `InstantRules`, `OdfSchema`, `ValidationReport`, `EngineTextFinding`, `EngineTextReport`,
  `ENGINE_TEXT_MAX_BYTES` (from `validator.rs`)

None of these types, and no public function signature in the crate,
exposes `relaxng::*`, `xot::*`, `quick_xml::*`, or `zip::*` types
(`xot` is not even a dependency of `odf-relaxng` — only `odf-xml`,
`odf-validation`, `odf-projection`, and `odf-core` depend on it). Concretely, `OdfSchema` holds the compiled `relaxng` schema model
as a **private** field and builds a new engine validator for every part
(one reused across parts lets the patterns it derives pile up until a
later part overflows the engine's table), and its doc comment states the
intent directly: "the underlying engine type stays private."
`OdfSchema::validate()` takes a local `XmlPart` and a `&str` and returns
`Result<ValidationReport, AdapterError>` — every type in that signature is
defined in this crate.

Positions and subjects come from the byte offset the engine reports for
each error, resolved against the adapter's own index of the part: an
element at the `<` of its tag, an attribute at its name, text at its first
non-space character; the subject is `{namespace}local`. When the engine
stops at one of its own limits before it has found any error in the part,
`validate()` fails closed and `AdapterError::cause()` names the limit (an
`ENGINE_LIMIT_*` constant); after an error, the part is invalid with the
errors found so far. The content and manifest chunk planners, written for
the previous engine's cost, now only decide their fail-closed outcomes: the
part itself is validated whole.

## Design properties and where they are enforced

| Property | Enforced in |
| --- | --- |
| **Fail-closed behaviour** — an input that is malformed, ambiguous, or outside a declared contract is rejected rather than guessed at | `crates/odf-core/src/operations.rs`, `style_operations.rs`, `repair.rs`; `crates/odf-projection/src/projection.rs`; `crates/odf-xml/src/xml.rs`; `crates/odf-relaxng/src/diagnostic.rs`; `crates/odf-tool/src/protocol/engine.rs`. For example, the protocol's `valid_operation_request()`/`valid_repair_operation_request()` (`crates/odf-tool/src/protocol.rs`) accept only an exact, closed list of `(name, version)` pairs and reject everything else, including every earlier version of an operation. |
| **Resource limits** — fixed, non-configurable byte, entry-count, XML-depth/attribute/name, request/response, and wall-clock limits | `crates/odf-package/src/limits.rs` defines `ResourceLimits` and `ExecutionControl`; `crates/odf-xml/src/xml.rs`, `crates/odf-package/src/inspect.rs` and `manifest.rs`, and `crates/odf-validation/src/validation.rs` enforce the individual boundaries and report a `LIMIT_*`/`XML_LIMIT_*` code on the ones they exceed (see [`docs/protocol.md`](docs/protocol.md) for the full table). |
| **Workspace-relative path handling** — a caller only ever supplies a path relative to a trusted root; that root itself is never caller-controlled | `crates/odf-core/src/request_path.rs` (`RequestPath::parse` rejects absolute paths, `.`/`..` components, embedded NUL/`\`/`:`, and overlong paths/components) together with `crates/odf-core/src/workspace.rs` (`Workspace::open`/`open_source` resolve every path with `openat2` under `ResolveFlags::BENEATH \| NO_SYMLINKS \| NO_MAGICLINKS`, and additionally reject non-regular files and hard-linked sources). `odf-tool`'s CLI and protocol layer (`crates/odf-tool/src/main.rs`, `crates/odf-tool/src/protocol/engine.rs`) never open a file except through this pair. |
| **Deterministic output** — the same input and operation produce the same output bytes | `crates/odf-core/src/package_update.rs` copies every ZIP entry it does not mutate with `raw_copy_file()` (the compressed bytes are copied as-is, not decompressed and re-encoded), and `crates/odf-core/src/roundtrip.rs` asserts byte-for-byte equality of every such entry between source and output; the mutated XML part is always serialized through the single, fixed `xot` tree serializer in `crates/odf-xml/src/xml.rs` (with a fixed `TOKEN_PARAMETERS`), never through a path that could vary run to run. The protocol's canonical plan hashing (`crates/odf-tool/src/protocol/canonical.rs`, an RFC 8785–style canonical JSON serializer with sorted object keys) depends on the same operation producing the same canonical request bytes for its plan/commit hash check to be meaningful. |
| **`unsafe_code = "forbid"`** | The `[lints.rust]` table in each crate's `Cargo.toml` (`odf-core`, `odf-package`, `odf-projection`, `odf-relaxng`, `odf-tool`, `odf-validation`, `odf-xml`, `odfvalidator`); `odf-relaxng` additionally has `#![forbid(unsafe_code)]` in `crates/odf-relaxng/src/lib.rs`. The one exemption is `odfvalidator-capi`, whose `[lints]` tables instead deny `unsafe_op_in_unsafe_fn`, `clippy::missing_safety_doc`, and `clippy::undocumented_unsafe_blocks`. |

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
