# The `odf-tool protocol` JSON protocol

This document describes the fixed JSON protocol implemented by
`odf-tool protocol`: how it is invoked, the request and response
envelopes, the six actions, the operation registry, how a caller should
discover current capabilities instead of hard-coding them, and a full
reference of the diagnostic codes and resource limits the tool can
report.

The protocol is implemented in `crates/odf-tool/src/protocol.rs` and
`crates/odf-tool/src/protocol/engine.rs`, against the schemas in
`schemas/protocol/v1/` and the operation registry in
`schemas/operations/registry.json`.

## Invocation

```
odf-tool protocol --workspace <trusted-root> --assets <trusted-assets-root>
```

- `--workspace` is a trusted directory. Every path a request supplies
  (`source`, `output`) is resolved relative to this root only; see
  [`ARCHITECTURE.md`](../ARCHITECTURE.md) for how that is enforced.
- `--assets` is a trusted directory containing the pinned protocol
  schemas, the operation registry, and the RELAX NG schema lock
  (normally the repository root itself). The tool re-verifies the
  SHA-256 of every one of these assets against constants embedded at
  build time (by `crates/odf-tool/build.rs`) before processing the
  request; if any asset is missing or has been tampered with, it fails
  closed with `TOOL_SCHEMA_ASSET_FAILURE` and does not process the
  request at all.

The tool reads **exactly one** JSON request object from stdin (bounded to
1 MiB — see the resource limits below) and writes **exactly one** JSON
response line to stdout. The process exit code is derived from the
response's error category (0 on success); see the exit-code table under
"Protocol-level codes" below. A panic anywhere in request handling is
caught and converted into a `TOOL_INTERNAL_FAILURE` response rather than
crashing the process or leaking a Rust panic message.

## Request envelope

Every request is a single JSON object with these fields, common to all
six actions:

| Field | Type | Notes |
| --- | --- | --- |
| `protocolVersion` | integer | Must equal `1` (`PROTOCOL_VERSION`). |
| `requestId` | string | 1–64 characters, `[A-Za-z0-9._-]+`. Echoed back in the response. |
| `action` | string | One of `inspect`, `project`, `validate`, `apply`, `repair`, `tables`. |
| `source` | string | A workspace-relative path, 1–4096 characters. |
| `expectedSourceSha256` | string | 64 lowercase hex characters. The request is rejected with `SOURCE_HASH_MISMATCH` if the source file's actual SHA-256 does not match — a caller must read a document's current hash (for example from a prior `inspect`) before acting on it. |
| `options` | object | Action-specific; see below. |

`apply` and `repair` additionally require `output` (a second
workspace-relative path, which must differ from `source`) and
`operations` (an array of operation objects — exactly one for `repair`,
one to 100 for `apply`). Both actions follow the same **plan-then-commit**
pattern, selected by `options.mode`:

- **`mode: "plan"`** — no `expectedPlanSha256` field. The tool validates
  and normalizes the request, computes a canonical SHA-256 of the
  resulting plan (using an RFC 8785–style canonical JSON encoding —
  see `crates/odf-tool/src/protocol/canonical.rs`), and returns that
  hash together with the normalized operations, **without writing
  anything**.
- **`mode: "commit"`** — requires `expectedPlanSha256`. The tool
  recomputes the same canonical plan hash and rejects the request with
  `PLAN_HASH_MISMATCH` unless it matches exactly. Only then does it
  perform the mutation and publish the result to `output`.

This means a caller can never commit a mutation it has not already seen
the exact, canonicalized plan for — there is no way to jump straight to
`mode: "commit"` on a request the tool has not already approved with the
identical hash.

`apply`'s operations are drawn from the registry's `productionOperations`
list. `repair`'s single operation is drawn from `repairOperations` only —
the protocol validates operation names for the two actions against
disjoint vocabularies at the request-validation stage (`crates/odf-tool/src/protocol.rs`'s
`valid_operation_request()` vs `valid_repair_operation_request()`), so
which code path runs is never chosen by the caller naming an arbitrary
operation.

The style operations (`set_style_properties`, `create_paragraph_style`,
`reanchor_paragraph_style`, `set_page_layout_properties`) can be
combined in one `apply` request, but
not with the other `apply` operations. They run in request order, each
on the document as the earlier ones left it: a later operation's
`expectedStyleName` must name the style its paragraph carries after the
earlier operations (a copy-on-write moves the paragraph to a new
`P7OP<n>` style), so several properties of one target belong in a single
`set_style_properties` operation. If any operation fails, the request
fails and no output is written.

## Response envelope

A **success** response has: `protocolVersion`, `requestId`, `status:
"success"`, `action`, `tool` (name/version/source revision/build target),
`source` (the resolved path, byte count, SHA-256, media type, and
detected ODF version), `result` (action-specific — see below),
`diagnostics` (possibly empty), and `provenance`.

An **error** response has: `protocolVersion`, `requestId`, `status:
"error"`, `action` (nullable — null if the action itself could not be
determined), `error` (`code`, `category`, `message`, `retryable`),
`diagnostics`, and optionally `provenance` and a partial `result` (used
by some `validate` failure paths to still carry a validation-shaped
result).

`provenance` (present on essentially every response) carries:

```json
{
  "protocolSchemaSha256": "...",
  "operationRegistrySha256": "...",
  "schemaLockSha256": "..."
}
```

## Discovering capabilities instead of hard-coding a schema

**A caller should not hard-code which operations, ODF versions, or
validation profiles the tool currently accepts.** Every `inspect`
response's `result.capabilities` object reports the live set, read
directly from the running binary's own registered tables — not from a
copy of a document a caller might have made earlier. A real (trimmed)
example, produced by running `odf-tool protocol` against the
`CORPUS-ODT-MIN.odt` fixture checked into `fixtures/corpus/`:

```json
{
  "result": {
    "capabilities": {
      "actions": ["inspect", "project", "validate", "apply", "repair", "tables"],
      "operations": [
        { "name": "replace_text_block", "operationVersion": 3 },
        { "name": "set_cell_range_values", "operationVersion": 3 },
        { "name": "replace_text_frame_text", "operationVersion": 4 },
        { "name": "set_style_properties", "operationVersion": 8 },
        { "name": "create_paragraph_style", "operationVersion": 3 },
        { "name": "reanchor_paragraph_style", "operationVersion": 3 },
        { "name": "set_page_layout_properties", "operationVersion": 1 }
      ],
      "repairOperations": [
        { "name": "delete_unused_automatic_styles", "operationVersion": 16 },
        { "name": "converge_duplicate_automatic_styles", "operationVersion": 21 },
        { "name": "delete_duplicate_automatic_style_definitions", "operationVersion": 2 },
        { "name": "bind_document_settings", "operationVersion": 1 },
        { "name": "complete_layout_grid", "operationVersion": 1 },
        { "name": "disable_external_leading_under_word_grid_metrics", "operationVersion": 1 },
        { "name": "rename_converted_named_styles", "operationVersion": 4 },
        { "name": "delete_unused_converted_named_styles", "operationVersion": 4 }
      ],
      "odfVersions": ["1.1", "1.2", "1.3", "1.4"],
      "validationProfiles": ["strict-odf", "extended-odf"],
      "resourceProfile": "default-v1",
      "readContracts": { "inspect": 2, "project": 7, "validate": 3, "tables": 1 }
    }
  }
}
```

This is why an operation's version is part of its identity everywhere in
the protocol: whenever the accepted-input surface of an operation
changes, its version number changes too, its previous version stops being
production (the reason is recorded in `CHANGELOG.md`), and the protocol
rejects every request naming that older version outright
(`OPERATION_UNSUPPORTED` for `apply`, or the equivalent rejection for
`repair`). A caller that
fetches capabilities before building a request, rather than hard-coding
a version it saw once, will not silently start sending requests the tool
no longer accepts.

The `readContracts` object versions the four read-only response shapes
(`inspect`, `project`, `validate`, `tables`) independently. Each is a schema
`const` in the response schema, so a caller can detect a shape change
mechanically instead of by guesswork; bumping one always changes the
response schema's bytes, which rotates `provenance.protocolSchemaSha256`
too.

## Actions

- **`inspect`** — read-only. Returns structural facts about the package
  (entry count, declared vs. actual uncompressed bytes) plus the
  `capabilities` object described above. Requires at least one of
  `content.xml` or `styles.xml` to be present.
- **`project`** — read-only. Returns a windowed slice of the computed-style
  projection (see `crates/odf-projection/src/projection.rs`): an ordered outline
  of nodes with their resolved style and per-property provenance for text
  and presentation documents. Presentation paragraph styles resolve the
  node, enclosing shape, and enclosing frame segments in that order before
  the paragraph default. Drawing-page styles that carry text or paragraph
  properties and table default-cell styles are refused rather than omitted.
  Paragraph and heading nodes also carry `effectiveIndents`: the left
  margin, right margin and first-line indent in points, as LibreOffice lays
  the paragraph out, each with the attribute and style that decided it.
  This includes the `loext:margin-left`/`loext:margin-right`/`loext:text-indent`
  values LibreOffice writes in font-relative units (`ic`, `em`), which
  `computedProperties` does not list. A value that depends on something the
  projection does not model — list numbering, `style:auto-text-indent`, a
  percentage, a relative font size, or an `em` value whose script font sizes
  differ — is `null` with an `unresolved` reason instead of a guess.
  `options.addresses` (1–256 element paths) keeps only the nodes at those
  addresses, in document order, and fails with
  `PROJECTION_ADDRESS_NOT_FOUND` if any of them names no projected node;
  `options.propertyKeys` (1–64 keys) keeps only those entries of each
  node's `computedProperties` and leaves `effectiveIndents` alone;
  `options.effectiveIndents` is `include` by default, and `omit` drops
  `effectiveIndents` from every node. The window pages through the filtered
  nodes, and `stats.nodeCount` stays the document's total.
  Keys are checked for form only, so a key that names no projected property
  keeps no entry: `style:text-properties/none:none` (`none` is not a prefix
  the projection emits) returns every node with an empty
  `computedProperties` — addresses, kinds, excerpts, style names, outline
  levels and indents only, a small fraction of the full size and so far
  fewer windows. A caller that only needs to choose nodes can read this skeleton
  first and then request the chosen nodes' properties with
  `options.addresses`. Indents are often a large share of what the skeleton
  still carries; adding `options.effectiveIndents: "omit"` leaves them out
  too, and the chosen nodes' own request returns them.
  For a presentation, several nodes can share one excerpt: a text box
  projects as a `frame`, the `paragraph` inside it and the `span` inside
  that, all with the same text; choose the node of the kind you are asked
  about. An enclosing node's address is a prefix of the nested node's —
  `0/1`, `0/1/0/0`, `0/1/0/0/0`.
  How much the skeleton saves depends on the document family. For a text
  document it is small next to the full projection, not next to the
  document's own XML — for some documents it is larger — so it helps a
  caller choose nodes rather than fit a document into a context the XML
  would not fit. For a presentation it is typically a small fraction of
  the XML, so reading the skeleton, choosing nodes and then fetching them
  is how a caller with a small context can work with a presentation whose
  XML it could not hold.
  For a text document, a caller whose model has a small context can go one
  step further and render the skeleton as rows before prompting: a header
  line of the five field names `address`, `kind`, `styleName`,
  `outlineLevel` and `excerpt`, then one line per node in the order
  returned with those fields in that order, every line's fields separated
  by tabs, a `null` or absent field written as the empty string, and each
  tab, line feed or carriage return inside the excerpt replaced by a space.
  The rows keep the addresses unchanged, so the chosen nodes are fetched
  with `options.addresses` as above. Tried with a small local model, the
  rows helped it choose nodes in text documents but not in presentations,
  which read better from the JSON skeleton.
  `options.propertyEncoding` is `inline` by default. With `table`, each
  returned node replaces `computedProperties` with ordered `propertyIds`,
  and the result carries a window-local `propertyTable` in first-reference
  order. Decoding those ids reproduces the inline node array exactly. The
  window boundary and `stats.projectionBytes` are calculated before this
  encoding step, so selecting `table` changes neither.
  `options.offset` selects where the window starts; the response's window
  carries a `nextOffset` when more nodes remain, so a caller pages through
  a large document by looping on it. If a single node's serialized JSON
  would itself exceed the window's byte budget, the request fails closed
  with `PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET` rather than truncating that
  node. Requires both `content.xml` and `styles.xml`.
- **`tables`** — read-only, text documents only (any other family fails
  with `PROJECTION_SOURCE_UNSUPPORTED`). Returns every `table:table` under
  `office:text`, nested tables included, in document order (an outer table
  before the tables nested in it), each laid out as a logical grid, so a
  reader can answer "what is at row r, column c" without replaying ODF's
  repeat and span rules. It does not depend on `project` succeeding: a
  document that `project` refuses for a reason unrelated to tables (for
  example a table default-cell style) still yields its grids.
  Each table carries its `address` (the element path `project` uses; a
  table the path format cannot represent fails the request with
  `PROJECTION_SOURCE_UNSUPPORTED`), `rowCount`, `columnCount`, `columns`,
  `rows` and `cells`, and, only when present, `name` (`table:name`),
  `parent` (for a nested table: the enclosing table's `address` and the
  1-based `row`/`col` of the cell holding it), and `width`/`relWidth`.
  `columns` has one entry per declared logical column (`width`,
  `relWidth`) and may be shorter than `columnCount`, which is the larger of
  the declared columns and the widest row; `rows` has one entry per logical
  row (`height`, `minHeight`, and `header: true` for a row inside
  `table:table-header-rows`). Sizes are the raw ODF strings, resolved as the
  projection resolves styles (the node's style, its parent chain, then the
  family default), not converted. Optional keys are omitted, never `null`.
  Repeated rows and cells are expanded, and `cells` lists every position,
  row-major and 1-based, in one of four forms:
  - an anchor — `row`, `col`, `rowSpan`, `colSpan`, `text`, and `tables`
    (the addresses of the tables nested in the cell) when there are any;
  - a covered position — `row`, `col`, `coveredBy` (the position of the
    anchor whose span covers it);
  - a covered position whose `table:covered-table-cell` holds text — the
    same plus `hiddenText`, because applications hide that text and a
    reader should still see that it exists;
  - `missing: true` — no cell element occupies the position (a short row).

  A cell's `text` is its paragraphs (`text:p`, `text:h`, wherever they sit
  in the cell: lists, sections, text boxes) in document order, joined with
  `\n`; an empty paragraph contributes an empty line. Within a paragraph,
  white space follows ODF 1.2 Part 1 §6.1.2: tab, CR and LF in character
  data become spaces, then leading and trailing spaces are removed and runs
  of spaces collapse to one. `text:s` (repeated `text:c` times), `text:tab`
  and `text:line-break` are not character data: they insert spaces, a tab
  and a line feed exactly as written and take no part in the collapsing.
  Annotations, note bodies, tracked changes, embedded objects and images,
  `svg:title`/`svg:desc`, binary data and nested tables contribute no text
  (a nested table has its own entry). Text is not truncated.
  A table whose cells cannot form one grid fails the whole request with
  `TABLE_GRID_CONFLICT`, whose message names the table address, the kind —
  a cell under an earlier cell's span (`cell-under-span`), overlapping spans
  (`span-overlap`), a row span past the last row (`span-beyond-rows`), or a
  covered cell outside every span (`orphan-covered`) — and the 1-based
  position. A table without rows is not a conflict: it has `rowCount: 0`
  and no cells.
  A table with more than 100,000 grid positions (`rowCount × columnCount`)
  or declared columns fails with `TABLE_GRID_EXCEEDS_LIMIT`. The counts are
  computed before anything proportional to a repeat attribute is built, so
  a repeat count cannot make the tool allocate an arbitrary grid. The window
  uses `project`'s byte budget but pages over whole tables:
  `options.offset` is a table index, and the response's `window` carries
  `returnedTableCount` and, only when tables remain, `nextOffset`. A table
  is never split; one whose serialized grid alone exceeds the budget also
  fails with `TABLE_GRID_EXCEEDS_LIMIT`, and the message says which limit
  was hit. `options.addresses` (1–256 element paths) keeps only the tables
  at those addresses, in document order, and fails with
  `PROJECTION_ADDRESS_NOT_FOUND` if any of them names no table.
  `stats.tableCount` is always the document's total. Requires both
  `content.xml` and `styles.xml`.
- **`validate`** — read-only. Runs RELAX NG validation (via `odf-relaxng`)
  under the requested `validationProfile` (`strict-odf` or
  `extended-odf`) and optional `odfVersion`
  expectation, and returns a `PackageValidationReport`-shaped result. This
  is the one action that still produces a (possibly `toolFailure`) result
  even when the package fails to open structurally.
- **`apply`** — mutating, two-phase (see above). Runs one to 100
  production operations against the source and publishes the result to
  `output` on commit. The published output is itself re-validated before
  the response is returned, and the response's `output.validation` field
  reports that outcome.
- **`repair`** — mutating, two-phase, but with a different contract from
  `apply`:
  - Its precondition set does **not** include schema compliance — a
    repair operation may run against a document that a strict `validate`
    call would reject.
  - Instead, it is gated on (a) **preservation**: every part the
    operation did not declare it would rewrite must come out
    byte-for-byte unchanged (violation: `REPAIR_PRESERVATION_VIOLATION`),
    and (b) a **declared metric** actually improving in the direction the
    operation promises (violation: `REPAIR_METRIC_NOT_IMPROVED`).
  - `repair` **does not imply the output is schema-valid**. The response
    honestly reports the output's validation outcome as one of three
    states: **valid** (validated under the request's `validationProfile`),
    **invalid** (validated and found to still fail, with the specific
    error codes attached), or **undetermined** (no trustworthy outcome
    was obtained, with a machine-readable `cause`:
    `VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT` (the XML under test exceeded a
    fixed size threshold — see the resource limits table below — so the
    validation engine was never started, to avoid a measured
    multi-minute stall on large documents), `VALIDATION_DEADLINE_BUDGET_EXCEEDED`
    (the engine started but did not finish within its share of the
    request's time budget), `VALIDATION_NOT_ATTEMPTED_PLAN_PHASE` (the
    plan phase never attempts this check, by design), or
    `VALIDATION_TOOL_FAILURE` (the validator itself failed)).
    A `repair` response of `"success"` therefore only means the
    preservation and metric conditions held — it is a statement about
    what changed, not a claim about the output's schema conformance. See
    the `ValidationVerdict` type and its computation in
    `crates/odf-core/src/package_update.rs` for exactly when each cause
    applies.

## The operation registry

`schemas/operations/registry.json` is the single source of truth for
every operation the tool currently exposes. Only the current version of
each operation is listed; earlier versions are removed and always
rejected. It has three top-level array sections:

- **`productionOperations`** — the operations `apply` currently accepts.
  Exactly one entry may have `production: true` per operation name.
- **`repairOperations`** — the `repair` action's own vocabulary,
  versioned the same way, but kept in a separate section (disjoint from
  the other two by name) rather than mixed into `productionOperations`.
  Besides the production repair operations it holds one test-build-only
  entry (`testBuildOnly: true`, `production: false`).
- **`testOperations`** — operations that exist only to exercise the
  protocol machinery itself (`experimental_replace_text`); never
  advertised outside a build with the `protocol-test-operation` Cargo
  feature enabled, and never counted as a capability of a real operation.

`crates/odf-tool/src/protocol.rs`'s `verify_assets()` re-derives the
SHA-256 of every production operation's schema file at startup and
checks it, field for field, against the matching registry row — the
registry and the schema files cannot silently drift apart.

### Current production operations (`apply`)

| Name | Version | Document family | What it does |
| --- | --- | --- | --- |
| `replace_text_block` | 3 | text (ODT) | Replaces the text of a bookmarked text block. |
| `set_cell_range_values` | 3 | spreadsheet (ODS) | Sets string/number/boolean values into a rectangular A1-style cell range. |
| `replace_text_frame_text` | 4 | presentation (ODP) | Replaces the text of a named text frame on a named slide. |
| `set_style_properties` | 8 | text (ODT) | Sets one or more style properties as one change (setting a paragraph's `fo:margin-left`, `fo:margin-right` or `fo:text-indent` also removes the `loext:` attribute of the same name, which LibreOffice would otherwise honor if it came later), either by editing a specific node's style in place (with copy-on-write if the style is shared) or by editing a named style definition directly, affecting all of its users. The paragraph-path mode can land on a paragraph, a table cell, a graphic frame, or a table, depending on the addressed element. |
| `create_paragraph_style` | 3 | text (ODT) | Creates a new named paragraph style with a set of properties and an optional parent style. |
| `reanchor_paragraph_style` | 3 | text (ODT) | Changes which named style a specific paragraph refers to. |
| `set_page_layout_properties` | 1 | text (ODT) | Sets one or more `style:page-layout-properties` attributes (page size, margins, borders, padding, the `style:layout-grid-*` family) on the page layout a named master page refers to. The target names the **master page**, because LibreOffice renames page layouts on re-save while master page names survive. A page layout shared by several master pages is deep-copied under a `PL7OP<n>` name and only the target master page is moved onto the copy; a page layout with a single user is edited in place. Rewrites `styles.xml` only. |

### Current production operations (`repair`)

| Name | Version | What it does |
| --- | --- | --- |
| `delete_unused_automatic_styles` | 16 | Deletes automatic styles in the paragraph, text, table-cell, table-row, table-column, or table family in text or presentation documents when they have no reference. A table's own `table:name` is not a reference. Empty presentation style references in the supported attribute set are absent; non-empty row and column defaults count as table-cell references. |
| `converge_duplicate_automatic_styles` | 21 | Converges the users of a group of fully duplicate paragraph, text, table-cell, table-row, table-column, or table automatic styles in text or presentation documents onto a single canonical style. A table's own `table:name` is not a reference. Empty presentation style references in the supported attribute set are absent; non-empty row and column defaults are rewritable table-cell references. Does not delete any definitions. |
| `rename_converted_named_styles` | 4 | Renames named styles under `office:styles` in `styles.xml` that match the converted-document fingerprint and have at least one reference, rewriting all of their references. |
| `delete_unused_converted_named_styles` | 4 | Deletes named styles under `office:styles` in `styles.xml` that match the converted-document fingerprint and have zero references anywhere in the package. |
| `delete_duplicate_automatic_style_definitions` | 2 | Removes surplus identical table-cell, table-row, table-column, or table automatic-style definitions with the same name, keeping the first definition and every reference unchanged. |
| `bind_document_settings` | 1 | Binds the OpenOffice settings namespace and writes the closed two-item Word compatibility setting set when `settings.xml` contains no configuration items. |
| `complete_layout_grid` | 1 | Supplies the missing base and ruby heights for text-grid declarations whose pitch can be derived entirely from their page layout. |
| `disable_external_leading_under_word_grid_metrics` | 1 | When the honoured compatibility settings in `settings.xml` turn `MsWordCompGridMetrics` on (LibreOffice does so on every DOC/DOCX import), writes `AddExternalLeading=false` and changes nothing else. Under that flag LibreOffice scales fonts that declare a CJK code page to 1.27 times their height and still adds the font's external leading. A document without the flag, or with external leading already off, has nothing to repair. The setting is document-wide. |

## Diagnostic code reference

The native `odfvalidator` conformance report also has its own checks
outside the `odf-tool` wire protocol. `ODF_DUPLICATE_ID` is an error in
region `other` for each distinct ID value repeated in one XML part. It
makes the report invalid while preserving the part's schema verdict.
A position identifies the second occurrence unless the filter rewrote
the XML.

The check runs after a valid or invalid verdict from an ODF document
schema, on the same XML, separately for each root and sub-document part.
The selected schema must type the attribute as ID in every pattern for
that element. `crates/odfvalidator/src/conformance/ids/table.rs` lists
these uses; it is generated from the schemas, and each use is confirmed
by a duplicate and a distinct document against the ODF Toolkit validator.
Animation IDs count only in strict mode for ODF 1.2–1.4, because the
Toolkit drops animations when it filters. Wildcard content, manifest,
signature and MathML schemas, and references to missing IDs are outside
this check.

Foreign-content filtering runs first, so an ID inside dropped content
does not count. Xot refuses a repeated `xml:id` while it parses, before
the filter can run. The native validator then filters a copy in which
that attribute has another name, and restores the name before
validation. `odf-tool` does not do this: its extended profile still
reports `XML_TREE_PARSE_FAILED`.

More rules of the native report follow the ODF Toolkit validator and
differ from `odf-tool`:

- ODF 1.0 documents are validated, with the ODF 1.0 schemas. A document
  without a version, or with an empty one, is ODF 1.1. Any other declared
  version, such as 1.5, leaves the report undetermined with
  `ODF_VERSION_UNSUPPORTED`; here the ODF Toolkit validator gives a verdict.
- `date`, `time` and `dateTime` values are checked by shape, not by range:
  `0000-00-00T10:42:44` is accepted.
- The foreign-content filter also drops animations, MathML and names in no
  namespace, and before ODF 1.2 `xml:*`, XHTML, GRDDL and database names.
  Before ODF 1.2 it keeps the content of a foreign element unless
  `office:process-content` is present and not `true`.
- Encryption declared in the manifest stops validation with
  `UNSUPPORTED_ENCRYPTED_PACKAGE` only when it concerns something the
  report reads: a part of the document or of a sub-document, `mimetype`, a
  file in `META-INF/`, a directory or the whole package. A document whose
  Basic libraries or pictures alone are encrypted is validated as usual.
- Packages in ZIP64 form on one disk are read, as are entries whose two
  headers need different versions to extract, or whose data descriptor only
  the local header announces. A descriptor that both headers announce may be
  absent if the local header has the CRC-32 and both sizes outside a ZIP64
  field; the entry is then decompressed and compared with them even if the
  report does not use it. A ZIP64 end record with optional data, or a ZIP64
  record or field that does not hold exactly what the classic fields leave
  to it, is `ZIP64_RECORD_INVALID`; ZIP64 sizes that differ from those in
  the central directory are `ZIP_LOCAL_CENTRAL_SIZE_CRC_MISMATCH`. Either
  leaves the report undetermined.
- An XML part may declare `US-ASCII` or `ASCII` if every byte of it is
  ASCII. A declaration that is not at the start of the part, has a version
  other than 1.0 and 1.1 or is malformed in another way is `XML_MALFORMED`.
  So are the encoding name `UTF8` and a processing instruction whose target
  is `xml` in any case.
- `mimetype` must come first in the central directory as well as in the
  file; otherwise the report has `ODF_MIMETYPE_NOT_FIRST`.
- If the archive comment holds a second end record that has the wrong
  comment length or describes an empty directory, the report is undetermined
  with `ZIP_EOCD_MISSING`.
- More than 256 namespace declarations on one element of a part the report
  reads, the manifest included, leave the report undetermined with
  `XML_LIMIT_NAMESPACES`. The ODF Toolkit validator has no such limit.

The tool has three separately scoped code vocabularies.
Each table below lists every variant of the corresponding enum, in
source order, confirmed by counting the enum's variants directly in its
source file.

### `ValidationCode` (`crates/odf-validation/src/validation_diagnostic.rs`) — 13 codes

These appear in a `PackageValidationReport`'s `diagnostics`, produced by
the `validate` action and by `odf-tool validate`.

| Wire code | Meaning |
| --- | --- |
| `ODF_DIFFERENTIAL_MISMATCH` | The fixed validation oracles disagree with each other. |
| `ODF_EXTERNAL_REFERENCE` | The document contains an external reference that was not accessed. |
| `ODF_PACKAGE_INVALID` | The ODF package structure is invalid. |
| `ODF_REFERENCE_MISSING` | A package-relative reference target is missing. |
| `ODF_SCHEMA_ASSET_MISSING` | A required fixed ODF schema asset is missing. |
| `ODF_SCHEMA_HASH_MISMATCH` | A fixed ODF schema asset failed its integrity check. |
| `ODF_SCHEMA_INVALID` | The XML part is not allowed by the selected ODF schema. |
| `ODF_SOURCE_PART_ABSENT` | The source document does not contain a part this action requires. |
| `ODF_VALIDATION_RESOURCE_LIMIT` | Validation stopped at a fixed resource boundary. |
| `ODF_VALIDATOR_FAILURE` | The validator could not produce a trustworthy result. |
| `ODF_VERSION_CONFLICT` | ODF version declarations disagree. |
| `ODF_VERSION_UNSUPPORTED` | The declared ODF version is unsupported or missing. |
| `ODF_XML_MALFORMED` | The ODF XML part is not well-formed or is unsafe to parse. |

### `DiagnosticCode` (`crates/odf-relaxng/src/diagnostic.rs`) — 5 codes

These are `odf-relaxng`'s own, narrower diagnostic vocabulary (the
adapter's stable, externally-visible codes; `odf-core`'s `validation.rs`
maps them onto the `ValidationCode` table above where they surface in a
`PackageValidationReport`).

| Wire code | Meaning |
| --- | --- |
| `ODF_XML_MALFORMED` | The XML is not well-formed, or a namespace is invalid. |
| `ODF_SCHEMA_INVALID` | The document does not conform to the selected RELAX NG schema. |
| `ODF_SCHEMA_ASSET_MISSING` | A required schema is missing from the lock. |
| `ODF_SCHEMA_HASH_MISMATCH` | The schema lock or asset bytes do not match the values pinned in the executable. |
| `ODF_VALIDATOR_FAILURE` | The schema lock's format, paths, routing, or include policy are invalid. |

### `ProtocolCode` (`crates/odf-tool/src/protocol.rs`) — 43 codes

These are the protocol-level `error.code` values an `odf-tool protocol`
error response can carry. Each has a fixed `category` (which in turn
fixes the process exit code) and a fixed `retryable` flag —
`RESOURCE_CANCELLED` is the **only** code with `retryable: true`.

Exit code by category: `protocol` → 2, `policy` → 2, `document` → 3,
`resource` → 4, `operation` → 5, `tool` → 6. Success is exit 0.

| Wire code | Category | Meaning |
| --- | --- | --- |
| `OPERATION_ARGUMENT_INVALID` | operation | The operation arguments do not satisfy the registered contract. |
| `OPERATION_DOCUMENT_FAMILY_MISMATCH` | operation | The operation does not support the source document family. |
| `OPERATION_NO_CHANGE` | operation | The operation would not change the selected canonical value. |
| `OPERATION_POSTCONDITION_FAILED` | operation | An operation postcondition did not hold. |
| `OPERATION_PRECONDITION_FAILED` | operation | An operation precondition did not match the source. |
| `OPERATION_STYLE_ALREADY_EXISTS` | operation | A style with the requested name already exists. |
| `OPERATION_STYLE_COW_EXHAUSTED` | operation | The copy-on-write style namespace is exhausted. |
| `OPERATION_STYLE_KEY_UNSUPPORTED` | operation | The style property key is not supported. |
| `OPERATION_STYLE_NOT_FOUND` | operation | The referenced style does not exist. |
| `OPERATION_STYLE_PRECONDITION_MISMATCH` | operation | A style operation precondition did not match the source. |
| `OPERATION_STYLE_TARGET_INVALID` | operation | The style operation target path is invalid. |
| `OPERATION_TARGET_AMBIGUOUS` | operation | The requested operation target is ambiguous. |
| `OPERATION_TARGET_MISSING` | operation | The requested operation target does not exist. |
| `OPERATION_TARGET_OVERLAP` | operation | Multiple operations selected an overlapping target. |
| `OPERATION_TARGET_UNSUPPORTED` | operation | The target contains a structure that the registered operation version does not support. |
| `OPERATION_UNSUPPORTED` | operation | The requested operation is not registered (unknown name/version, or naming an earlier version or a repair-only operation from `apply`). |
| `PLAN_HASH_MISMATCH` | document | Commit does not match the approved canonical plan. |
| `PLAN_PRECONDITION_MISMATCH` | document | The provided plan fingerprint does not match the recomputed plan. |
| `POLICY_PATH_REJECTED` | policy | A request path was rejected by policy. |
| `PROJECTION_ADDRESS_NOT_FOUND` | document | An address in `project`'s or `tables`' `options.addresses` names no projected node or table. |
| `PROJECTION_NODE_EXCEEDS_WINDOW_BUDGET` | resource | A single projection node exceeds the window byte budget. |
| `PROJECTION_SOURCE_UNSUPPORTED` | document | The source document contains a construct the projection cannot represent (for example an unsupported document family, an unclassified style reference, a table default-cell-style source, or drawing-page text properties). |
| `PROTOCOL_ACTION_UNSUPPORTED` | protocol | Protocol action is not supported. |
| `PROTOCOL_INVALID_REQUEST` | protocol | Request does not match protocol schema. |
| `PROTOCOL_VERSION_UNSUPPORTED` | protocol | Protocol version is not supported. |
| `REPAIR_METRIC_NOT_IMPROVED` | operation | The declared repair metric did not improve. |
| `REPAIR_PRECONDITION_UNSUPPORTED` | operation | A repair-specific precondition could not be satisfied (for example an unsupported conditional style map, an automatic style name reused across style families, or a reference the repair cannot statically verify — the specific cause is carried in `diagnostics[].cause`). |
| `REPAIR_PRESERVATION_VIOLATION` | operation | The repair rewrote a part it did not declare. |
| `REPAIR_XML_PART_UNREADABLE` | operation | The source declares an XML part this tool cannot read. |
| `RESOURCE_CANCELLED` | resource | Processing was cancelled (the only retryable code). |
| `RESOURCE_DEADLINE_EXCEEDED` | resource | Processing exceeded the fixed deadline. |
| `RESOURCE_REQUEST_LIMIT` | resource | The request exceeded the fixed byte limit. |
| `RESOURCE_RESPONSE_LIMIT` | resource | The response exceeded the fixed byte limit. |
| `RESOURCE_VALIDATION_LIMIT` | resource | Processing stopped at a fixed resource boundary (see the resource limits table below). |
| `SOURCE_DOCUMENT_INVALID` | document | Source document does not satisfy the package policy or the selected validation profile. |
| `SOURCE_HASH_MISMATCH` | document | Source fingerprint does not match the request. |
| `SOURCE_PART_ABSENT` | document | The source document does not contain a part this action requires. |
| `TABLE_GRID_CONFLICT` | document | A table's cells cannot be laid out as one grid; the message names the table address, the conflict kind and the 1-based position. |
| `TABLE_GRID_EXCEEDS_LIMIT` | resource | A table has more than 100,000 grid positions or declared columns, or its serialized grid alone exceeds the window byte budget; the message says which. |
| `TOOL_INTERNAL_FAILURE` | tool | The tool could not produce a trustworthy response. |
| `TOOL_IO_FAILURE` | tool | The tool could not complete a trusted I/O operation. |
| `TOOL_SCHEMA_ASSET_FAILURE` | tool | A fixed protocol or schema asset failed integrity verification. |
| `TOOL_SERIALIZE_FAILURE` | tool | The tool could not serialize its result. |

## Resource limits

`crates/odf-package/src/limits.rs`'s `ResourceLimits::default()` defines the
fixed `default-v1` resource profile. None of these are
configurable by a request — they are compiled-in constants.

| Limit | Value | `cause` reported when exceeded |
| --- | --- | --- |
| Source package size | 268,435,456 bytes (256 MiB) | `LIMIT_SOURCE_SIZE_EXCEEDED` |
| ZIP entry count | 10,000 | `LIMIT_ENTRY_COUNT_EXCEEDED` |
| Manifest file-entry count | 10,000 (same field, checked separately against `META-INF/manifest.xml`) | `LIMIT_MANIFEST_ENTRY_COUNT_EXCEEDED` |
| Per-entry uncompressed size | 268,435,456 bytes (256 MiB) | `LIMIT_ENTRY_SIZE_EXCEEDED` |
| Total uncompressed size | 1,073,741,824 bytes (1 GiB) | `LIMIT_TOTAL_SIZE_EXCEEDED` |
| Compression ratio | 1000:1 | `LIMIT_COMPRESSION_RATIO_EXCEEDED` |
| XML nesting depth | 256 | `XML_LIMIT_DEPTH` |
| XML attributes per element | 1,024 | `XML_LIMIT_ATTRIBUTES` |
| XML name length | 1,024 bytes | `XML_LIMIT_NAME_BYTES` |
| Protocol request size | 1,048,576 bytes (1 MiB) | `RESOURCE_REQUEST_LIMIT` at the protocol layer; `VALIDATION_REQUEST_SIZE_EXCEEDED` for the `odf-tool validate` CLI subcommand |
| Protocol response / stdout size | 4,194,304 bytes (4 MiB) | `RESOURCE_RESPONSE_LIMIT` at the protocol layer; `VALIDATION_STDOUT_SIZE_EXCEEDED` for `odf-tool validate` |
| Wall-clock deadline | 60 seconds | `DEADLINE_EXCEEDED` (core) / `RESOURCE_DEADLINE_EXCEEDED` (protocol) |
| `repair` best-effort validation attempt threshold | 524,288 bytes (512 KiB) of validated XML | Not a rejection: the outcome is reported as undetermined, with cause `VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT`, instead of starting the validation engine (see the `repair` action above) |
| Validation engine: patterns derived while validating one part | 1,048,576 | `ENGINE_LIMIT_PATTERNS` |
| Validation engine: attributes of one element, namespace declarations included | 256 | `ENGINE_LIMIT_ATTRIBUTES` |
| Validation engine: one attribute value | 8,388,608 bytes (8 MiB) | `ENGINE_LIMIT_ATTRIBUTE_VALUE` |
| Validation engine: typed text between two tags (for example in `office:binary-data`) | 8,388,608 bytes (8 MiB) | `ENGINE_LIMIT_TEXT` |
| Validation engine: element nesting | 1,024 (the XML nesting depth limit above stops a package first) | `ENGINE_LIMIT_DEPTH` |

The last five are the RELAX NG engine's own (`relaxng`, see
`ARCHITECTURE.md`), not the resource profile's. When the engine reaches
one before it has found any error in a part, validation stops as a tool
failure with code `ODF_VALIDATOR_FAILURE` and the limit as `cause`; once it
has found an error, the part is invalid with the errors found so far.
`classify_resource_code()` below does not treat them as resource
conditions.

`crates/odf-package/src/limits.rs` also defines a single classification
function, `classify_resource_code()`, that recognizes `CANCELLED`,
`DEADLINE_EXCEEDED`, and any code starting with `LIMIT_` or
`XML_LIMIT_` as a resource/control condition — this is the one place in
the codebase this classification is allowed to live, so the protocol
layer's mapping onto `RESOURCE_CANCELLED` / `RESOURCE_DEADLINE_EXCEEDED`
/ `RESOURCE_VALIDATION_LIMIT` cannot drift out of sync between call
sites.
