# third-party/

License texts kept for content this repository vendors, ships, or links
against. The rule: **a license text lives here only as long as something in
the repository is derived from, or links against, the party it belongs to.**
When that stops being true, the text is removed in the same audit pass that
notices it, not left behind "just in case".

## Layout

- `licenses/Apache-2.0.txt`, `licenses/MIT.txt` — the two generic SPDX
  license texts used across this tree. They are the canonical copies that
  the `genawaiter`/`genawaiter-macro`/`genawaiter-proc-macro` crate entries
  under `licenses/crates/` duplicate verbatim, because those crates'
  published sources carry no standalone `LICENSE` file (see each crate's
  `UPSTREAM-LICENSE-DECLARATION.json`). `Apache-2.0.txt` is also
  byte-identical to the repository's own root `LICENSE-APACHE`.

- `licenses/oasis/` — the OASIS IPR Policy governing the OpenDocument
  RELAX NG schemas vendored under `schemas/odf/`. Referenced by path from
  `schemas/schema-lock.json` (`assets[].licenseText`); do not remove or move
  without updating every one of those entries. The schemas' own notices ship
  with the `odfvalidator-capi` archive, in the schema section of its
  `THIRD-PARTY-RUST.txt` that `scripts/build-capi-archive.sh` writes.

- `licenses/w3c/W3C-2002.txt` — the W3C Software Notice and License
  linked by the five MathML 3 schemas in `schemas/mathml/3/`. The archive
  notice includes this text and each file's original copyright comment.

- `licenses/crates/<name>-<version>/` — one directory per third-party Rust
  crate in the workspace's normal or build dependency graph **for any
  target** (see "Regenerating the crate inventory" below). Each holds that
  crate's own license file(s) as shipped in its published source
  (`LICENSE*`, `COPYING*`, `UNLICENSE`, `NOTICE*`, or an
  `UPSTREAM-LICENSE-DECLARATION.json` note when the crate ships none).
  Workspace member crates (`odf-core`, `odf-package`, `odf-projection`,
  `odf-relaxng`, `odf-tool`, `odf-validation`, `odf-xml`, `odfvalidator`,
  `odfvalidator-capi`) are not included here — they are this repository,
  not third-party.

  A crate taken from git rather than a registry (today only `relaxng`, see
  `CONTRIBUTING.md`) is third party too. Its directory also holds an
  `UPSTREAM-SOURCE.json`: `crate`, `version`, `git` (the repository URL as
  `Cargo.lock` writes it), `rev` (the full 40-character revision, equal to
  the one in `Cargo.lock`), `upstream` and `upstreamBase` (the repository
  and commit the revision builds on), `changes` (each path the revision
  changes against that base, with a one-line summary) and `note`. Its
  license files come from the git checkout
  (`$CARGO_HOME/git/checkouts/<repository>-<hash>/<short rev>/`).
  `scripts/build-capi-archive.sh` fails, naming the crate, when a package
  `Cargo.lock` takes from git has no such file or the file's crate, version,
  repository or revision differs; it copies the file into the archive's
  `THIRD-PARTY-RUST.txt` and the repository and revision into
  `PROVENANCE.json`.

- `licenses/rust-std/<channel>/<name>-<version>/` — license texts of the
  crates the Rust standard library links into the static library that
  `scripts/build-capi-archive.sh` builds, for those crates the toolchain's
  own notice (`share/doc/rust/COPYRIGHT-library.html`, shipped with the
  archive) does not list. `<channel>` is the `rust-toolchain.toml` channel;
  the versions are that toolchain's (its `library/Cargo.lock`, which the
  `rust-src` component carries). Each directory holds the crate's own
  license file(s) as shipped in its published source, by the same rule as
  `licenses/crates/`. The build script fails when a standard library crate
  in the archive is covered neither by that notice nor here.

## What is intentionally *not* here

This repository no longer runs external Java/Python validators (jing, the
ODF Toolkit `odfvalidator`, the `openpreserve/odf-validator`, `odfdo`) or
LibreOffice as test oracles, and none of their binaries or jars ship with
the repository. License texts for those tools and their transitive
dependencies (formerly under `licenses/maven/`, `licenses/openpreserve-*`,
and `licenses/libreoffice-*`) were removed once nothing in the repository
referenced them by path. Fixture documents that were originally produced
using LibreOffice are still shipped under `fixtures/`, but
`fixtures/corpus.json` records them as carrying this project's own
`MIT OR Apache-2.0` license with `thirdPartyContent: false` for every
entry — the LibreOffice version, build ID, filter, and locale used to
generate them are preserved there as generation metadata, not as a license
obligation.

Dev-only dependencies are not listed: every current dev-dependency
(`serde_json`, `zip`) is also a normal dependency elsewhere in the
workspace.

## Regenerating the crate inventory

The library is consumed as source and may be built for platforms other than
the development host, so the inventory covers every target, not just the
one you happen to build on:

```bash
cargo tree -e normal,build --target all --locked --offline --prefix none --workspace
```

Compare the crate `name-version` pairs that command reports (excluding the
workspace members, the lines that carry a local path) against the directory
names under `licenses/crates/`. A crate taken from git also carries a
parenthesis, `relaxng v0.1.0 (https://…?rev=…#…)`, and is third party:

- a crate/version in the graph but missing a directory needs one added,
  copying that crate's own license file(s) from the local cargo registry
  checkout (`$CARGO_HOME/registry/src/*/<name>-<version>/`, `CARGO_HOME`
  defaults to `~/.cargo`); if the crate ships no license file of its own,
  record that fact in an `UPSTREAM-LICENSE-DECLARATION.json` next to a copy
  of the matching generic SPDX text instead of inventing license text;
- a directory whose crate/version no longer appears in that graph (a
  version bump or a removed dependency) is deleted.
