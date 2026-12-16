# Contributing

## Prerequisites

- **Rust.** `rust-toolchain.toml` pins a development toolchain
  (`channel = "1.96.0"`, targets `x86_64-unknown-linux-gnu` and
  `x86_64-pc-windows-msvc`) so contributors build with a consistent
  compiler. The Windows target is used only by `scripts/check.sh`'s
  `cargo check` of the read-side and validator crates. The workspace's
  **minimum supported Rust version** is declared separately, in the
  workspace `Cargo.toml`'s `rust-version = "1.88"`.
- **Python 3.10+, standard library only.** The host-level test suite
  under `tests/host/` and its `odf_rs_host` support package
  (`from odf_rs_host import RustToolHost, ToolConfig`) import nothing
  outside the Python standard library (`hashlib`, `json`, `os`,
  `pathlib`, `selectors`, `signal`, `stat`, `subprocess`, `threading`,
  `time`, `dataclasses`, `typing`, `re`). No `pip install` is needed to
  run them.

## Running the tests — order matters

Run these three commands, in this order:

```bash
cargo test --workspace --all-targets --locked
cargo build -p odf-tool --features protocol-test-operation
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest discover -s tests/host -t .
```

There is no CI. `scripts/check.sh` runs the whole local gate in the right
order — `cargo fmt --check`, `cargo clippy -D warnings` (with and without
the `protocol-test-operation` feature), a `cargo check --target
x86_64-pc-windows-msvc` of the read-side crates (`odf-package`, `odf-xml`,
`odf-relaxng`, `odf-validation`, `odf-projection`) and the validator crates
(`odfvalidator`, `odfvalidator-capi`), the three commands above — and
`scripts/check.sh --msrv` also runs the Rust tests on the MSRV toolchain.
Run it before committing a change to dependencies, the protocol, or
anything you intend to release.

The order matters because of the second command. `tests/host/` drives the
compiled `target/debug/odf-tool` binary as a subprocess (directly, or via
`ODF_RS_TOOL_BINARY` if you point it elsewhere), and some of those tests
need the CLI's feature-gated diagnostic subcommands
(`experimental-replace-text`, `experimental-xml-resource`) and the
feature-gated test operation in the protocol
(`experimental_replace_text`), which only exist when the crate is built
with `--features protocol-test-operation`. A plain `cargo test
--workspace` (the first command) also builds `odf-tool`, but **without**
that feature — so it overwrites `target/debug/odf-tool` with a binary
that does not have those subcommands. Running the Python suite before
the feature build, or running a plain `cargo build`/`cargo test` after
it, silently swaps back to a binary the host tests do not fully exercise.

## The C ABI smoke test

`scripts/capi-smoke.sh` checks the `odfvalidator-capi` static library from
C. It is separate from `scripts/check.sh` because it needs two more
prerequisites: a C compiler (`cc`) and valgrind. Run it before committing a
change to `crates/odfvalidator-capi/` (including its header) or to
`crates/odfvalidator/`.

The script runs the crate's `panic-injection` unit tests and clippy with
that feature, builds the static library in release twice (plain, and with
the test-only `panic-injection` feature), links
`crates/odfvalidator-capi/tests/c/smoke.c` against each with the system
libraries rustc reports (`--print native-static-libs`), and runs every case
under `valgrind --error-exitcode=99 --leak-check=full`. A case passes only if
it exits 0 and valgrind reports zero errors and no definitely lost bytes.

The validator reads no schema from disk: `odf-relaxng` embeds the locked
schemas, so the static library needs no file beside it.

## The optional real-world corpus

`tests/host/test_repair.py`'s `RepairActionTests` class exercises the
`repair` action against real ODT documents rather than synthetic
fixtures. Those documents are not vendored in this repository — they are
registered by git blob hash in `fixtures/real-world/corpus-lock.json`
(name, blob hash, expected SHA-256, and some observed characteristics
per document), to be fetched from an external git checkout on demand.

To run that test class, set `ODF_RS_REAL_WORLD_CORPUS` to the path of a
local checkout that contains the commit named in
`fixtures/real-world/corpus-lock.json`'s `source.commit`:

```bash
ODF_RS_REAL_WORLD_CORPUS=/path/to/checkout \
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest tests.host.test_repair -v
```

The test locates each document with `git -C <checkout> cat-file blob
<blob>` and verifies its SHA-256 against the lock file before using it.
**If the variable is unset (or does not point to a directory), or the
lock file's commit is not present in that checkout, `RepairActionTests`
is skipped entirely** — this corpus is not a regression gate, and the
test suite is written to skip explicitly rather than silently pass when
the documents are unavailable. `RepairCapabilityTests` and
`ProtocolTestOperationBuildTests` in the same file need no corpus and
never skip.

## How to add or change an operation (`apply` or `repair`)

Bumping an operation's version, or adding a new one, touches every one of
these places; missing one leaves the system internally inconsistent
(for example, advertising a version the protocol does not actually
accept, or accepting a version the registry does not know about).
`cargo test --workspace` pins most of these relationships against each
other and will fail if only some of them are updated.

1. **Add the new schema file** under `schemas/operations/`, following the
   existing `<name>-v<N>.schema.json` naming, with the request schema's
   `const` for `operationVersion` set to the new version.
2. **Update `schemas/operations/registry.json`** with a row for the new
   version, `production: true`, whose `schemaPath` points at the new schema
   file and whose `schemaSha256` is that file's actual SHA-256. For an
   `apply` operation, replace the old row and delete its schema file. For a
   `repair` operation, retain the prior row and schema with
   `production: false` so contract transitions remain independently
   verifiable. In either case, **add an entry to `CHANGELOG.md`** (under
   `## Unreleased`, and under the operation in `## Operation version
   history`) saying why the previous version was replaced.
3. **Update the request schema's own operation `$defs` entry** (in
   `schemas/protocol/v1/request.schema.json`) to match the new schema
   file's shape, including the `const` version bump.
4. **Update `crates/odf-tool/build.rs`** to point its `asset(...)` call
   for this operation at the new schema file path, so the build-time
   `ODF_RS_<NAME>_SCHEMA_SHA256` constant is computed from it.
5. **Update `crates/odf-tool/src/protocol.rs`**: bump the version (and,
   if the schema path changed, the path) in `OPERATION_SCHEMAS` (for
   `apply` operations) or `REPAIR_OPERATION_SCHEMAS` (for `repair`
   operations), and update the matching arm of `valid_operation_request()`
   or `valid_repair_operation_request()` to accept the new version (and
   continue rejecting the previous one).
6. **Update `crates/odf-tool/src/protocol/engine.rs`**: the `registered_operation()`
   table (for `apply`) or the equivalent match in
   `valid_repair_operation_request()`'s caller, and the version numbers
   returned by `active_capabilities()` / `active_repair_capabilities()`,
   so the advertised capability matches what is actually accepted.
7. **Update the version constant on the Rust side**: for a
   `RepresentativeOperation` or `StyleOperation`, the `*_VERSION`
   constant in `crates/odf-core/src/operations.rs` or
   `style_operations.rs`; for a `RepairOperation`, its `version()` method
   in `crates/odf-core/src/repair.rs` (there is a test,
   `repair_operation_version_matches_registry`, that fails if this and
   the registry disagree).
8. **Update `tests/protocol/contract.json`**'s recorded hashes
   (`operationRegistry.sha256`, and `protocolSchemaSha256` /
   `requestSchema.sha256` / `responseSchema.sha256` if either protocol
   schema file itself changed) to match the new file contents — a test in
   `crates/odf-tool/src/protocol.rs` re-verifies every hash in this file
   against the actual assets.
9. Run `cargo test --workspace --all-targets --locked` and fix whatever
   it flags; the tests above are designed to catch a partially-applied
   change rather than let it merge quietly.

## Dependency policy

- Each new crate dependency needs a concrete justification — what it is
  used for, and why the standard library or an existing dependency is
  not enough.
- `Cargo.lock` is committed; do not add it to `.gitignore` or exclude it
  from a change that touches dependencies.
- A git dependency, used only until a needed fix is in a release, names
  its full 40-character `rev`, never a branch or tag name. That commit also
  needs a tag on its repository that will not be removed, so that a
  shipped archive can still be rebuilt, and a
  `third-party/licenses/crates/<name>-<version>/UPSTREAM-SOURCE.json` that
  records the git URL, the `rev`, the upstream commit it is based on, and
  what it changes (see `third-party/README.md`).
- The Python host test suite has a stricter rule: standard library only,
  no `pip install`-able dependency at all.

## Code conventions

- Rust code is formatted with `cargo fmt --all`; `cargo fmt --all --check`
  must pass before a change is committed.
- `unsafe_code = "forbid"` is set in every crate's `[lints.rust]` but one
  (next item; `odf-relaxng` additionally has `#![forbid(unsafe_code)]` at
  its crate root). New code must not need to lift this.
- **The one exemption is `odfvalidator-capi`**, the C ABI. It is the FFI
  boundary, so it needs `unsafe` to read C pointers. The rule that comes with
  the exemption: its `[dependencies]` list `odfvalidator` and nothing else,
  and it contains no code that opens or reads a document — that stays in
  `odfvalidator` and below, under `forbid`. Every `unsafe` block in it
  carries a `// SAFETY:` comment (enforced by
  `clippy::undocumented_unsafe_blocks`). No other crate gets this
  exemption.
- Identifiers, comments, and doc comments are in English throughout the
  Rust and Python source.
- Rust tests live next to the code they test, in a `#[cfg(test)] mod
  tests { ... }` block at the bottom of the same file, not in a separate
  test crate or directory.
- Python tests use the standard library's `unittest` (test files named
  `test_*.py`, classes derived from `unittest.TestCase`), not `pytest`.
