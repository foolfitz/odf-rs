# odf-rs

`odf-rs` is a preservation-first library and command-line tool for reading,
validating, and carefully mutating OpenDocument Format (ODF) packages
(`.odt`, `.ods`, `.odp`) in Rust.

It started as a research prototype exploring whether a Rust ODF document
model could be built without depending on the Java ODF Toolkit (ODFDOM); it
is now being prepared for use as an independent library.

## Overview

`odf-rs` gives you:

- **Structural inspection** of an ODF package: ZIP entries, the
  `META-INF/manifest.xml` manifest, and the package media type, without
  requiring the document to be schema-valid.
- **Raw round-trip**: rewrite one XML part of a package while checking that
  every other ZIP entry is preserved byte-for-byte.
- **Namespace-aware XML handling**: a bounded, `quick-xml`-based reader for
  read-only scans, and an `xot`-based tree model for the XML that is
  actually mutated and re-serialized.
- **RELAX NG validation** against the OASIS ODF 1.1, 1.2, 1.3, and 1.4
  schemas, which are vendored under `schemas/odf/` and integrity-checked
  against a lock file before use. The native validator also checks ODF 1.0
  documents.
- **A fixed JSON protocol** (see [`docs/protocol.md`](docs/protocol.md))
  through which an untrusted or automated caller — for example, a host
  process driven by a large language model — can inspect a document,
  request a read-only computed-style projection, and apply a small,
  versioned set of schema-validated operations, without being able to
  choose arbitrary file paths or arbitrary XML mutations.

The library is organized as eight Rust crates plus a CLI; see the table
below.

## What it is not

- It is **not** a port or reimplementation of the Java ODF Toolkit
  (ODFDOM). It shares no code with it and does not depend on any Java
  library or the JVM.
- It does **not** do layout or rendering. There is no page-layout engine
  and nothing in this repository produces a visual rendering of a
  document.
- It contains **no LLM or prompt-handling code**. The JSON protocol is
  designed so that a caller of that kind can drive it safely, but the
  protocol itself is a fixed, schema-validated request/response format
  with no model-specific logic anywhere in the codebase.
- It does not open a network connection at run time. Every schema and
  operation asset it uses is a local file, integrity-checked by SHA-256
  before use.

## Crates

| Crate | Description |
| --- | --- |
| [`odf-core`](crates/odf-core) | Fail-closed checks, raw round-trip, and safe-publish core for ODF packages. Owns workspace-relative path handling, atomic publish, the operation and repair implementations, and the validated package-update pipelines. Re-exports the modules of `odf-package`, `odf-xml`, `odf-validation`, and `odf-projection` at their `odf_core::` paths. |
| [`odf-package`](crates/odf-package) | ZIP container reading, manifest, resource limits, and package inspection for ODF packages. Also owns `Diagnostic`/`PackageError`, the error type `odf-xml`, `odf-validation`, `odf-projection`, and `odf-core` report failures through. |
| [`odf-projection`](crates/odf-projection) | Read-only computed-style projection and table grids for ODF text documents, behind the protocol's `project` and `tables` actions. |
| [`odf-relaxng`](crates/odf-relaxng) | RELAX NG schema lock, routing, and diagnostics adapter for ODF profiles. Responsible only for schema locking, ODF-version/role routing, and stable schema diagnostics; package lint, manifest, and cross-part checks live in `odf-package` and `odf-validation`. |
| [`odf-tool`](crates/odf-tool) | Command-line tool and JSON protocol front end for `odf-core`. Exposes the `inspect`, `validate`, `round-trip`, and `protocol` subcommands described below. |
| [`odf-validation`](crates/odf-validation) | Package validation for ODF documents: schema-version and conformance-profile routing, foreign-content filtering for `extended-odf`, RELAX NG validation through `odf-relaxng`, and the public validation report types. |
| [`odf-xml`](crates/odf-xml) | Bounded XML pre-scans and namespace-aware XML mutation and serialization for ODF parts. |
| [`odfvalidator`](crates/odfvalidator) | Validation entry point for the odfvalidator product, behind its C ABI: a conformance report that checks a package against the OpenDocument specification with embedded schemas, and classifies every finding through a disposition table. Depends on `odf-package`, `odf-xml`, `odf-relaxng` and `odf-validation`. |
| [`odfvalidator-capi`](crates/odfvalidator-capi) | C ABI of the odfvalidator product: a static library and the hand-written header `include/odfvalidator.h`. Depends only on `odfvalidator`, and is the one crate without `unsafe_code = "forbid"`. |

None of the crates are published to crates.io yet (`publish = false` in
`Cargo.toml`); consume them as path or git dependencies for now.

## Build and test

```bash
cargo build --workspace
cargo test --workspace --all-targets --locked
```

The workspace's minimum supported Rust version is declared as
`rust-version = "1.88"` in the workspace `Cargo.toml`. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the full, order-sensitive test
procedure (including the Python host-level test suite).

## CLI quick start

Build the tool, then point it at a workspace directory and a package
inside it — `odf-tool` only ever opens paths that are relative to the
`--workspace` root you give it:

```bash
cargo build -p odf-tool
./target/debug/odf-tool inspect --workspace fixtures/corpus --source CORPUS-ODT-MIN.odt
```

This prints the structural inspection report as one JSON line. A trimmed
excerpt of a real run against the checked-in `CORPUS-ODT-MIN.odt` fixture
looks like this (the full report also lists every ZIP entry and manifest
entry):

```json
{
  "ok": true,
  "report": {
    "resourceProfile": "default-v1",
    "packageMediaType": "application/vnd.oasis.opendocument.text",
    "sourceSha256": "7ceb962a88103fac95e9ab2b24ce65016c332c59d802ce67ada6dcbdccb244fa",
    "sourceBytes": 9007,
    "declaredTotalUncompressedBytes": 35054,
    "actualTotalUncompressedBytes": 35054,
    "entries": ["...9 ZIP entries..."],
    "manifest": { "fileEntries": ["...8 manifest entries..."] }
  }
}
```

To validate the same document against a locked OASIS schema:

```bash
./target/debug/odf-tool validate \
  --workspace fixtures/corpus --source CORPUS-ODT-MIN.odt \
  --profile strict-odf --expected-version 1.4
```

which reports, again trimmed:

```json
{
  "protocolVersion": "validation-v1",
  "ok": true,
  "toolFailure": false,
  "report": {
    "profile": "strict-odf",
    "valid": true,
    "schemaValid": true,
    "odfVersion": "1.4",
    "packageMediaType": "application/vnd.oasis.opendocument.text",
    "validatedParts": ["...5 parts, each with its schema asset ID..."],
    "diagnostics": []
  }
}
```

Run `odf-tool --help` for the full list of subcommands, including
`round-trip` (rewrite one part while preserving every other ZIP entry
byte-for-byte) and `protocol` (the JSON protocol described next).

## The JSON protocol

`odf-tool protocol` reads one JSON request from stdin and writes one JSON
response to stdout, against a fixed, versioned schema. This is the
intended entry point for an automated or untrusted caller. See
[`docs/protocol.md`](docs/protocol.md) for the request/response envelopes,
the operation registry, and the full diagnostic-code and resource-limit
reference.

Because each repair request contains one operation, the automatic-style
sequence has an external driver: [`tools/repair_pipeline.py`](tools/repair_pipeline.py).
It runs duplicate-definition removal, duplicate-style convergence, and
unused-style deletion in that fixed order. Operation versions, style families,
and document families come from the registry, and the driver refuses to start
if the live production repair set changes without an explicit placement or
exclusion decision. Repairs that do not feed that automatic-style chain,
including document-settings binding and layout-grid completion, are invoked
independently rather than assigned an arbitrary pipeline order.

```bash
tools/repair_pipeline.py --binary target/release/odf-tool --assets . \
  --out-dir /tmp/repaired --json /tmp/repair-report.json a/doc.odt b/doc.odt
```

The report names every operation and family, its metric and public error code,
and the input and output digests. Exit status 0 means the pipeline ran even if
some repair steps found nothing to improve; status 1 reports a driver failure
or a failure the tool attributes to itself (error category `tool`, for example
a binary built against other assets), with the report still written; and
status 2 reports a pre-run refusal. Run
`tools/repair_pipeline.py --print-steps` to inspect the registry-derived steps.

## License

Copyright (c) 2026 OSSII.

Licensed under either of

- MIT license ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

## Status

Pre-1.0. The crates are not published to crates.io. The JSON protocol, the
operation registry, and the Rust APIs of all three crates may still
change without notice.
