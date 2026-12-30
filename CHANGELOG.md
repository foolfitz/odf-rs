# Changelog

All notable user-visible changes to the `odf-tool` protocol and its
assets are recorded here.

## Unreleased

### Native conformance

- The native validator reports `ODF_DUPLICATE_ID` once per repeated ID
  value in a document part. It covers every attribute the schema types as
  ID (87 elements in ODF 1.2–1.4; 0.5.0 covered 16), except on
  animations, which the ODF Toolkit validator ignores in extended mode
  and before ODF 1.2. Each use is confirmed against that validator.
  References to missing IDs remain unchecked.
- A repeated `xml:id` no longer leaves extended validation undetermined.
  The foreign-content filter runs first, and only the IDs it keeps are
  compared. ODF 1.1 ignores the extension attribute `xml:id`.
- The native validator gives the ODF Toolkit validator's verdict in four
  more cases (0.5.2); `odf-tool` is unchanged:
  - ODF 1.0 documents are validated, with the schemas OASIS published for
    that version. The C ABI gains `ODFV_FORCE_VERSION_1_0`.
  - Dates and times are checked by shape, so the `0000-00-00T…` values
    LibreOffice has written are accepted.
  - The foreign-content filter uses that validator's namespace list: it
    also drops animations, MathML and names in no namespace.
  - A document of which only Basic libraries, pictures or other entries
    the report does not read are encrypted is validated. One whose own
    content is encrypted stays undetermined.
- The native validator reads more of what other programs write (0.5.3).
  `odf-tool` is unchanged.
  - ZIP64 packages on one disk, for example from Python's `force_zip64`,
    Info-ZIP's `-fz`, node archiver, ZipStream-PHP and Commons Compress.
    The two end records must agree, and so must all ZIP64 sizes.
  - Headers of an entry that need different versions to extract (Java's
    ZIP file system), and a data descriptor only the local header
    announces (fflate). A descriptor that both headers announce and
    that is absent is accepted if the local header is complete and the
    entry's data match it.
  - XML parts declared as `US-ASCII` (Python's ElementTree), if every byte
    is ASCII.
  - An empty `office:version` selects ODF 1.1, as no version does.
- Two native verdicts are corrected (0.5.3). A manifest with more than 64
  namespace declarations on one element is read instead of invalid; more
  than 256, in any part the report reads, is a limit
  (`XML_LIMIT_NAMESPACES`), not an error. An XML declaration without a
  version, or with one other than 1.0 and 1.1, is an error in both modes:
  extended validation was undetermined, and strict validation accepted 1.2.
- The foreign-content filter, also behind `odf-tool`'s `extended-odf`
  profile, takes linear time on text split by many foreign elements and
  checks the deadline while it removes them. A 19 KB package could hold it
  for 20 seconds.
- `odfvalidator` and `odfvalidator-capi` are now at 0.5.4. The C header
  and `odfv_version()` report the same version. 0.5.0 introduced the
  arena-based validator, a larger pattern table and per-part ID checks;
  0.5.1 completes the ID checks; 0.5.2 adds the four cases above; 0.5.3
  reads more packages, as described above; 0.5.4 adds the stricter checks
  below.
- The native validator checks formula content against the W3C MathML 3
  grammar, including root formulas. Legacy x-formula parts keep their
  warning.
- From ODF 1.2 the native validator checks package signature files against
  the OASIS signature schema. This checks XML structure only. The shared
  schema lock revision and its protocol digest change.
- The native validator checks that `mimetype` comes first both in the file
  and in the ZIP central directory (0.5.4). A second end record in the archive
  comment that hides the directory leaves validation undetermined.
- The native validator reports `XML_MALFORMED` for a misplaced or malformed
  XML declaration and for a processing instruction whose target is `xml` in
  any case. These checks leave `odf-tool` unchanged.

### Validation engine

- **The RELAX NG engine is `relaxng` (relaxng-rust) instead of
  `oxixml-relaxng`.** Upstream `5bcd8b2` treats `^` and `$` in XSD
  patterns as literals so that cell addresses such as `$Sheet1.$A$1`
  match. The pinned fork accepts literal brackets in `anyURI` queries
  and fragments, raises the pattern limit from 65,536 to 1,048,576, and
  raises the limits on one attribute value and on typed text between two
  tags from 1 MiB to 8 MiB, for `odf-tool` too
  (`third-party/licenses/crates/relaxng-0.1.0/UPSTREAM-SOURCE.json`).
  `odfvalidator` reports it as `relaxng 0.1.0 git:1c35daab47d1`.
- **Two kinds of verdict change.** An `xlink:href` the previous engine
  wrongly rejected as `anyURI` is accepted: a fragment
  with non-ASCII characters, unencoded or `%hh` (for example an internal
  link to a heading with a Chinese name), and a query-only reference such
  as `?x`. And a part on which the engine reaches one of its own limits
  before it finds any error gets no verdict: validation is a tool failure
  with code `ODF_VALIDATOR_FAILURE` and the limit in `cause`
  (`ENGINE_LIMIT_PATTERNS`, `ENGINE_LIMIT_ATTRIBUTES`,
  `ENGINE_LIMIT_ATTRIBUTE_VALUE`, `ENGINE_LIMIT_TEXT` or
  `ENGINE_LIMIT_DEPTH`; see Resource limits in `docs/protocol.md`). A limit
  reached after an error leaves the part invalid, with the errors found so
  far.
- **Every schema diagnostic has a position**, from the byte offset the
  engine reports: an element at the `<` of its tag, an attribute at its
  name, text at its first non-space character. Line and column used to be
  given only when the name occurred once in the part. A part the
  foreign-content filter rewrote still has none.
- **One diagnostic per start tag for bad attributes.** The engine reports
  only the first bad attribute of a start tag, so an element with several
  bad attribute values gives one diagnostic instead of one per value.
  Verdicts are not affected.
- The engine stores grammar definitions in an arena. Dropping the
  compiled schema releases the arena, including recursive definitions.
- The `validate` response shape is unchanged (`cause` was already a free
  string), so `capabilities.readContracts.validate` stays 3. Large
  `content.xml` and manifest parts are validated whole; the chunk planners'
  fail-closed outcomes still apply.

### Protocol freeze

- **Operation registry has three sections.** `schemas/operations/registry.json`
  now holds `productionOperations`, `repairOperations` and
  `testOperations`. The `supersededOperations` section is removed.
- **Superseded apply-operation versions are removed.** Repair operations may
  retain a superseded schema row with `production: false` when the registry
  is used to verify both sides of a contract transition. Requests naming an
  older version remain rejected. Why each old version was replaced is
  summarized under [Operation version history](#operation-version-history).
- **The `phase` field is removed** from every registry row.
- Rotated `operationRegistrySha256` (the registry file changed).
- **Breaking: the `preservation-lab` validation profile is removed.** It
  never changed `valid`; its only effect was reporting
  `preservationAssertionsPassed`. Requests naming it are rejected by the
  request schema, the `odf-tool validate --profile` CLI option accepts
  `strict-odf` or `extended-odf`, and `capabilities.validationProfiles` is
  now `["strict-odf", "extended-odf"]`.
- **Breaking: `preservationAssertionsPassed` is removed** from every
  validation summary (`validate` results, and the output validation
  reported by `apply`/`repair`) and from the CLI validation report.
  Because this changes the `validate` result shape,
  `capabilities.readContracts.validate` and `validate`'s
  `readContractVersion` are bumped from 2 to 3.
- **Breaking: the resource profile identifier `experimental-default-v1` is
  renamed `default-v1`** (`capabilities.resourceProfile`, the `inspect`
  report's `resourceProfile`). The limit values are unchanged. The
  identifier is part of the canonical plan, so `planSha256` values for
  otherwise identical requests change.
- **Breaking: the CLI validation report's `protocolVersion` value
  `phase3-validation-v1` is renamed `validation-v1`.**
- Rotated `protocolSchemaSha256` (the request and response schemas
  changed).

### Additions

- **New read-only action: `tables`.** For a text document it returns every
  table, nested ones included, as a logical grid: each position of
  `rowCount × columnCount` is an anchor cell (with `rowSpan`, `colSpan`,
  whitespace-normalized `text` and any nested table addresses), a position
  covered by an anchor's span, or a missing position; columns and rows carry
  their raw widths and heights. Long merged tables were too hard for a model
  to read from XML, and `project` has no grid coordinates and is far too
  large for this purpose. The action does not need `project` to succeed.
  A table whose cells cannot form one grid fails with the new code
  `TABLE_GRID_CONFLICT`; a table over 100,000 positions or declared columns,
  or one too large for a window, fails with the new code
  `TABLE_GRID_EXCEEDS_LIMIT`. Both messages name the table. Adds `tables`
  to `capabilities.actions` and `capabilities.readContracts.tables` (1).
  `project`'s output and read contract are unchanged. Rotated
  `protocolSchemaSha256` (the request and response schemas changed).

- **Automatic-style repair covers table columns.**
  `delete_unused_automatic_styles` v15 and
  `converge_duplicate_automatic_styles` v20 accept `styleFamily:
  "table-column"`. The only rewritable carrier is
  `table:table-column/@table:style-name` (a repeated column is one carrier);
  `loext:table-column` stays outside the fence. The accepted-input change
  replaces delete v14 and converge v19. `table` remains refused by both, and
  `delete_duplicate_automatic_style_definitions` keeps its `table-cell` /
  `table-row` fence.
- **Automatic-style repair covers tables, and a table's name is not a style
  reference.** `delete_unused_automatic_styles` v16 and
  `converge_duplicate_automatic_styles` v21 accept `styleFamily: "table"`.
  The only rewritable carrier is `table:table/@table:style-name`;
  `loext:table` stays outside the fence. Generators name each automatic
  table style after its table (`<table:table table:name="Table2"
  table:style-name="Table2">`), and both operations used to count that
  `table:name` as a possible style reference: convergence refused the source
  and deletion kept the definition. Both now ignore `table:table/@table:name`,
  which the ODF schema types as a plain string rather than a style
  reference; `table:name` on any other element, including `loext:table`,
  still counts. Deletion's reference scan is family-blind, so the second
  change reaches every family it accepts: a style of any family that is
  named only by a table's name is now deleted. Together these replace delete
  v15 and converge v20, and requests naming those versions are rejected.
  `delete_duplicate_automatic_style_definitions` keeps its `table-cell` /
  `table-row` fence.
- **Duplicate-definition deletion covers table columns and tables.**
  `delete_duplicate_automatic_style_definitions` v2 accepts `styleFamily:
  "table-column"` and `"table"` in addition to `table-cell` and `table-row`.
  In real documents, generators write the same automatic column style name
  and the same automatic table style name more than once, and convergence
  refuses such a document while the name stays doubly defined; removing the
  surplus identical copies first lets convergence run. The semantics are
  unchanged: the first copy is kept, divergent copies refuse the document,
  and a duplicated name also defined outside the inspected container,
  including in `styles.xml`, refuses it. `paragraph`, `text`, and `graphic`
  remain refused. The accepted-input change replaces v1, whose registry row
  and schema are retained with `production: false`; requests naming v1 are
  rejected. Rotated `protocolSchemaSha256` and `operationRegistrySha256`.
- **Empty presentation style references are absent.** `table:style-name`,
  `text:style-name`, `text:cond-style-name`, `text:visited-style-name`,
  `table:paragraph-style-name`, and
  `style:register-truth-ref-style-name` now behave as if omitted when empty
  in presentations. Text documents, `style:list-style-name`, and
  `style:master-page-name` retain their existing behavior. The accepted-input
  change bumps `delete_unused_automatic_styles` to v14 and
  `converge_duplicate_automatic_styles` to v19.
- **Automatic-style repair supports presentations.**
  `delete_unused_automatic_styles` v12 and
  `converge_duplicate_automatic_styles` v17 accept text and presentation
  document families. The other repair operations remain text-only, and a
  repair request whose declared family disagrees with the package is rejected.
- **Presentation table cells inherit row and column defaults.** Empty defaults
  are absent, row defaults win, covered cells do not inherit, and an unstyled
  cell after a carried row default remains fail-closed. Automatic-style repair
  counts non-empty defaults as table-cell references; converge v18 rewrites
  them and delete v13 keeps their definitions.
- **`project` supports presentation documents.** Shape text uses the node,
  shape, and frame presentation style chains before the paragraph default.
  Drawing-page text or paragraph properties remain fail-closed. The project
  read contract is bumped from 5 to 6.
- **`project` has an opt-in property table encoding.**
  `options.propertyEncoding: "table"` returns window-local `propertyIds`
  and a first-reference-ordered `propertyTable`; omitted or `"inline"`
  retains the existing node representation. Filtering and window accounting
  are completed on the inline form, so encoding does not change node
  selection, ordering, statistics, or effective indents.
- **`project` can leave out effective indents.**
  `options.effectiveIndents: "omit"` drops `effectiveIndents` from every
  node before the window is cut, so a node-choosing skeleton read
  (`propertyKeys` naming no property) is smaller and pages in fewer
  windows; omitted or `"include"` keeps the existing shape. Because a
  request can now remove a field the result otherwise always carries on
  paragraph and heading nodes, the project read contract is bumped from 6
  to 7.
- **New repair operation: `bind_document_settings` v1.** For an otherwise
  unowned `settings.xml`, it binds the OpenOffice namespace and writes the
  closed two-item Word compatibility setting set. Sources that already bind
  that prefix or carry any configuration item are refused rather than merged.
- **New repair operation: `disable_external_leading_under_word_grid_metrics`
  v1.** LibreOffice turns `MsWordCompGridMetrics` on for every DOC/DOCX
  import; under it, fonts that declare a CJK code page are scaled to 1.27
  times their height and the font's external leading is still added on top,
  so Chinese text runs taller than in Word. When the honoured configuration
  set (its name resolved as a QName in scope) turns that flag on, the
  operation writes `AddExternalLeading=false`, keeping the flag, and changes
  nothing else. An absent `AddExternalLeading` is written explicitly rather
  than left to LibreOffice's missing-item rule. A document without the flag,
  or already without external leading, has nothing to repair
  (`REPAIR_METRIC_NOT_IMPROVED`), which is also what a second run returns; a
  repeated or non-boolean item, or more than one honoured set, is refused.
  The setting is document-wide, so Latin text in the same document loses its
  external leading too.
- **New repair operation: `complete_layout_grid` v1.** It completes text-grid
  declarations that omit both grid-height attributes by deriving the line
  pitch from the page height, margins, and header/footer minimum heights in
  the same page layout. Existing height declarations are never overwritten.
- **New repair operation: `delete_duplicate_automatic_style_definitions`
  v1.** For `table-cell` and `table-row`, it removes surplus identical
  same-name definitions directly under the first automatic-style container,
  keeps the first copy in document order, and leaves every reference
  unchanged. It refuses the whole document if copies differ or if a name
  being deduplicated is also defined outside that view, including under a
  different style family or in `styles.xml`.
- **Automatic-style repair covers table rows and covered cells.**
  `converge_duplicate_automatic_styles` v16 counts and rewrites
  `table:covered-table-cell/@table:style-name`; both it and
  `delete_unused_automatic_styles` v11 accept the `table-row` family in
  addition to paragraph, text, and table-cell.
- **Drawing-shape text styles participate in projection and repair gates.**
  Paragraph and heading nodes inherit the nearest strict drawing-shape
  ancestor's `draw:text-style-name` chain after their own style and before
  the paragraph default. Because this changes computed properties and the
  accepted reference domain, the `project` read contract is bumped from 4
  to 5.

- **`project` reports effective paragraph indents.** Paragraph and heading
  nodes carry `effectiveIndents` (`marginLeft`, `marginRight`,
  `textIndent`): the indent in points LibreOffice lays the paragraph out
  with, and the attribute and style that decided it. This covers the
  `loext:margin-left`/`loext:margin-right`/`loext:text-indent` values
  LibreOffice writes in font-relative units (`ic`, `em`), which
  `computedProperties` cannot list. Declarations LibreOffice's import
  ignores (an `fo:` indent in `ic` or `em`, a `style:auto-text-indent`
  other than `true`/`false`) do not count, and the `fo:margin` shorthand
  does. A value that cannot be resolved without guessing is `null` with an
  `unresolved` reason. Because the `project`
  result shape changed, `capabilities.readContracts.project` and
  `project`'s `readContractVersion` are bumped from 3 to 4, and
  `protocolSchemaSha256` rotates.
- **`project` can be narrowed to the nodes and properties a caller needs.**
  `options.addresses` keeps only the nodes at those element paths, in
  document order; an address that names no projected node fails with the
  new `PROJECTION_ADDRESS_NOT_FOUND` code (category `document`).
  `options.propertyKeys` keeps only those `computedProperties` entries.
  The result shape is unchanged, so the `project` read contract stays 4;
  `protocolSchemaSha256` rotates (the request schema changed).
- **`apply` accepts several style operations in one request.** Up to 100
  `set_style_properties`, `create_paragraph_style` and
  `reanchor_paragraph_style` operations can share a request; before, a
  style operation had to be the only one. They run in request order, each
  on the document as the earlier ones left it: a paragraph that an earlier
  copy-on-write moved to a `P7OP<n>` style no longer matches its old
  `expectedStyleName`, and a style created earlier can be reanchored to.
  The first failing operation fails the request and nothing is written.
  Style operations still cannot share a request with the text and cell
  operations (`OPERATION_UNSUPPORTED`). Each operation's `index` in the
  result is its position in the request. Operation versions stay the
  same: what each operation accepts and does is unchanged, only which
  requests may combine them.
- **Breaking: `set_style_properties` v7 is replaced by v8.** `arguments` is
  now `{"styleProperties": [{"propertyKey": …, "propertyValue": …}, …]}`
  (1 to 32 distinct keys), applied to one target as one change, so several
  properties of one paragraph land on a single copy-on-write style instead
  of needing a request per property. Setting `fo:margin-left`,
  `fo:margin-right` or `fo:text-indent` under `style:paragraph-properties`
  also removes the `loext:` attribute of the same name from that element:
  LibreOffice lays the paragraph out with whichever of the two comes later,
  so updating an existing `fo:` attribute in place could leave the old
  `loext:` value in charge. Requests naming v7 are rejected with
  `OPERATION_UNSUPPORTED`. Rotated `operationRegistrySha256` and
  `protocolSchemaSha256`.
- **New `apply` operation: `set_page_layout_properties` v1.** Sets one or
  more `style:page-layout-properties` attributes (1 to 32 distinct keys,
  `fo:` or `style:` prefix — page size, margins, borders, padding and the
  `style:layout-grid-*` family) on the page layout a named master page
  refers to, as a single change. The motivation is a Word-exported ODT,
  which carries no text-grid base height, so LibreOffice lays a CJK grid
  page out with a different line count; the corrected value can now be
  supplied through the protocol instead of an out-of-band XML edit.
  The target names the **master page**
  (`anchorType: "master-page-name"`), not the page layout, because
  LibreOffice renames page layouts when it re-saves a document
  (`PL0` becomes `Mpm2`) while master page names survive — a value
  computed before that re-save can still be addressed after it.
  `preconditions.expectedPageLayoutName` must equal the master page's
  current `style:page-layout-name`. A page layout used by exactly one
  master page is edited in place; one shared by two or more is deep-copied
  under a `PL7OP<n>` name (header and footer styles included) with only the
  target master page pointed at the copy. Header and footer properties,
  `loext:` and `draw:` keys are rejected. Only `styles.xml` is rewritten.
  Rotated `operationRegistrySha256` and `protocolSchemaSha256`.

### Fixes

- **No position for a schema diagnostic in a part the foreign-content
  filter rewrote.** Under `extended-odf`, an `ODF_SCHEMA_INVALID` diagnostic
  in a part the filter changed carried a line and column in the filtered
  text, which is not the text the caller has. It now has neither. The
  diagnostics keep their order, and positions in parts the filter left
  unchanged, and under `strict-odf`, are unchanged. The response shape is
  unchanged.
- **Projection selects only the direct document-family body.** A nested
  `office:text` element can no longer displace the direct
  `office:presentation` body or make a presentation report itself as text.
- **Repair responses preserve the package media type.** Successful ODP
  commits now report the presentation media type instead of the text media
  type, and request/source family disagreements fail closed.
- **Style operations add a properties element where the schema puts it.**
  When `set_style_properties` or `create_paragraph_style` had to create a
  `style:paragraph-properties` in a style that already held a
  `style:text-properties` (or any properties element in a style holding a
  `style:map`), the new element was appended last. The output then failed
  validation and the request ended with `OPERATION_POSTCONDITION_FAILED` —
  for example setting a paragraph's margin on a style that only had text
  properties, or assigning a text property before a paragraph property on
  a copy-on-write style made from a common style. The element now goes
  after the family's own properties element and before
  `style:text-properties` and `style:map`, as the schema orders them. The
  operation versions stay the same: the accepted input and the response
  shape are unchanged, only requests that failed on this now succeed.
- **`set_style_properties` no longer gives a copy-on-write paragraph style
  an automatic parent.** When the target paragraph's style is a
  `content.xml` automatic style shared with other paragraphs, the new
  `P7OP<n>` style is now a clone of it (every attribute and child except
  `style:name`, including its own `style:parent-style-name`), as for the
  other families. Previously it was an empty style whose
  `style:parent-style-name` named the automatic style; LibreOffice does not
  resolve such a parent, so every inherited property (for example a fixed
  `fo:line-height`) was lost when the output was opened. A shared common
  style still gets an empty style with a parent link. The operation version
  stays 7: the accepted input and the response are unchanged, only the
  written `content.xml` differs.

## Operation version history

Each entry says why a version was replaced by the next one. The protocol
accepts only the current version of each operation; every earlier version
is rejected.

Two changes bumped many operations at once:

- <a id="deflate-header"></a>**Header classification.** Adding the
  `DEFLATE_LEVEL_HINT_NORMALIZATION` header classification turned a batch
  of sources previously rejected at commit with
  `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` into accepted ones, expanding the
  accepted-input surface.
- <a id="version-routing"></a>**Version routing.** Routing version
  detection through odfvalidator turned a class of sources previously
  rejected with `SOURCE_DOCUMENT_INVALID` (stripping `office:version` from
  `content.xml` in any fixture demonstrates this) into each operation's own
  outcome, expanding the accepted-input surface.

### `apply` operations

#### `replace_text_block` (current: v3)

- v1 → v2: [header classification](#deflate-header).
- v2 → v3: [version routing](#version-routing).

#### `set_cell_range_values` (current: v3)

- v1 → v2: [header classification](#deflate-header).
- v2 → v3: [version routing](#version-routing).

#### `replace_text_frame_text` (current: v4)

- v1 → v2: the text length v1 allowed gets truncated by LibreOffice's
  EditEngine on import, so v1 must be rejected.
- v2 → v3: [header classification](#deflate-header).
- v3 → v4: [version routing](#version-routing).

#### `set_style_properties` (current: v8)

- v1 → v2: [header classification](#deflate-header).
- v2 → v3: [version routing](#version-routing).
- v3 → v4: the `paragraph-path` mode adds a `table:table-cell` landing
  point, turning requests previously rejected with
  `OPERATION_STYLE_TARGET_INVALID` into the operation's own outcome
  (accepted-input surface expanded).
- v4 → v5: when a container holds more than one same-family, same-name
  definition, the operation now returns `OPERATION_TARGET_AMBIGUOUS`
  instead of its prior outcome (accepted-input surface contracted).
- v5 → v6: the `paragraph-path` mode adds a `draw:frame` landing point,
  turning requests previously rejected with
  `OPERATION_STYLE_TARGET_INVALID` into the operation's own outcome
  (accepted-input surface expanded).
- v6 → v7: the `paragraph-path` mode adds a `table:table` landing point,
  turning requests previously rejected with
  `OPERATION_STYLE_TARGET_INVALID` into the operation's own outcome
  (accepted-input surface expanded).
- v7 → v8: `arguments` takes a list of assignments (`styleProperties`)
  instead of one `propertyKey`/`propertyValue` pair (accepted-input
  surface changed), and a paragraph `fo:` indent assignment removes the
  `loext:` attribute of the same name, changing the written output.

#### `create_paragraph_style` (current: v3)

- v1 → v2: [header classification](#deflate-header).
- v2 → v3: [version routing](#version-routing).

#### `reanchor_paragraph_style` (current: v3)

- v1 → v2: [header classification](#deflate-header).
- v2 → v3: [version routing](#version-routing).

#### `set_page_layout_properties` (current: v1)

- v1 is the first version; it replaces nothing.

### `repair` operations

#### `delete_unused_automatic_styles` (current: v16)

- v1 → v2: the style-family fence widens to `paragraph | text`, and the
  metric is renamed accordingly (`unreferencedParagraphAutomaticStyles` →
  `unreferencedAutomaticStyles`).
- v2 → v3: superseded by v3 (no reason recorded).
- v3 → v4: the document-family criterion is now anchored to the direct
  child of `office:body`, so a spreadsheet with a decoy `office:text` flips
  from accepted to rejected (accepted-input surface contracted).
- v4 → v5: completing the classification table to part symmetry (55 → 86
  rows) lets the projection gate admit 39 more documents of the
  measured corpus: `REPAIR_POSTCONDITION_PROJECTION_FAILED` turns into
  acceptance (accepted-input surface expanded).
- v5 → v6: extending the classification table to 172 rows lets the
  projection gate admit a further 328 documents:
  `REPAIR_POSTCONDITION_PROJECTION_FAILED` turns into acceptance
  (accepted-input surface expanded).
- v6 → v7: [header classification](#deflate-header).
- v7 → v8: [version routing](#version-routing).
- v8 → v9: `styleFamily` now accepts `table-cell` (accepted-input surface
  expanded).
- v9 → v10: `styleFamily` now also accepts `table-row` (accepted-input
  surface expanded).
- v10 → v11: drawing-shape paragraph-style inheritance is now classified
  and resolved by the projection used as the repair verification basis.
- v11 → v12: the source-document family fence now also accepts presentation
  documents; the supported style families are unchanged.
- v12 → v13: non-empty row and column defaults count as table-cell references
  in presentation documents; empty defaults remain absent.
- v13 → v14: empty presentation style references in the supported attribute
  set no longer block source projection and never count as users.
- v14 → v15: `styleFamily` now also accepts `table-column` (accepted-input
  surface expanded).
- v15 → v16: `styleFamily` now also accepts `table`, and
  `table:table/@table:name` no longer counts as a reference, so in every
  accepted family a style named only by a table's name is deleted.

#### `converge_duplicate_automatic_styles` (current: v21)

- v1 → v2: the canonical serialization used for duplicate-group
  fingerprints is now injective and covers every child node, changing
  which groups are included and the metric's denominator.
- v2 → v3: added a precondition gate: a bucket whose carrier has fewer
  than 2 whole-value users but is referenced by 2 or more classified
  locations that can denote this family now rejects the whole operation,
  flipping a previously accepted input to rejected.
- v3 → v4: superseded by v4 (no reason recorded).
- v4 → v5: superseded by v5 (no reason recorded).
- v5 → v6: same change as `delete_unused_automatic_styles` v3 → v4 (the
  document-family criterion is anchored to the direct child of
  `office:body`; accepted-input surface contracted).
- v6 → v7: completing the classification table to part symmetry (55 → 86
  rows) lets the projection gate admit 39 more documents of the
  measured corpus: `REPAIR_POSTCONDITION_PROJECTION_FAILED` turns into
  acceptance (accepted-input surface expanded).
- v7 → v8: extending the classification table to 172 rows lets the
  projection gate admit a further 328 documents:
  `REPAIR_POSTCONDITION_PROJECTION_FAILED` turns into acceptance
  (accepted-input surface expanded).
- v8 → v9: [header classification](#deflate-header).
- v9 → v10: [version routing](#version-routing).
- v10 → v11: the parent domain of the precondition gate added in v3 drops
  two positions, letting documents without a group bucket flip from
  blocked to success (accepted-input surface expanded).
- v11 → v12: `styleFamily` now accepts `table-cell` (accepted-input
  surface expanded).
- v12 → v13: covered cells become projected table-cell-family nodes, so
  their references are family-determinate instead of fail-closed.
- v13 → v14: covered cells become rewritable carriers and participate in
  the convergence metric and canonical-name rewrite.
- v14 → v15: `styleFamily` now also accepts `table-row` (accepted-input
  surface expanded).
- v15 → v16: drawing-shape paragraph-style inheritance is now classified
  and resolved by the projection used as the repair verification basis.
- v16 → v17: the source-document family fence now also accepts presentation
  documents; the supported style families are unchanged.
- v17 → v18: non-empty row and column defaults are counted and rewritten as
  table-cell references in presentation documents; empty defaults are not.
- v18 → v19: empty presentation style references in the supported attribute
  set no longer block source projection and never enter the metric or rewrite
  set.
- v19 → v20: `styleFamily` now also accepts `table-column`, whose
  `table:table-column/@table:style-name` carriers enter the metric and
  canonical-name rewrite (accepted-input surface expanded).
- v20 → v21: `styleFamily` now also accepts `table`, whose
  `table:table/@table:style-name` carriers enter the metric and
  canonical-name rewrite, and `table:table/@table:name` no longer refuses a
  source whose table is named after a group member (accepted-input surface
  expanded).

#### `delete_unused_converted_named_styles` (current: v4)

- v1 → v2: on the same input, v1 deletes a style that is still referenced;
  v2 does not.
- v2 → v3: [header classification](#deflate-header).
- v3 → v4: [version routing](#version-routing).

#### `rename_converted_named_styles` (current: v4)

- v1 → v2: extending the classification table to 172 rows grows
  `rewrite_renamed_part()`'s rewrite domain from 80 triples to 126, so for
  the same input and byte-identical requests both versions' `plan` succeed
  but the published output bytes differ.
- v2 → v3: [header classification](#deflate-header).
- v3 → v4: [version routing](#version-routing).

#### `disable_external_leading_under_word_grid_metrics` (current: v1)

- v1 is the first version.

#### `delete_duplicate_automatic_style_definitions` (current: v2)

- v1 is the first version. Its measured style-family fence is `table-cell |
  table-row`.
- v1 → v2: `styleFamily` now also accepts `table-column` and `table`, where
  generators write the same automatic style name more than once and
  convergence refuses the document until the surplus copies are removed
  (accepted-input surface expanded; semantics unchanged).
