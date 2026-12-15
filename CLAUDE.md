# CLAUDE.md

Guidance for Claude Code when working in this repository. Start with
[`README.md`](README.md) (what the library is), [`ARCHITECTURE.md`](ARCHITECTURE.md)
(crate layout) and [`CONTRIBUTING.md`](CONTRIBUTING.md) (test procedure and
the checklist for changing an operation). If the task is to repair documents
with the tool rather than change the code, follow [`AGENTS.md`](AGENTS.md).

## Commands

Run the full procedure in this order — the host suite drives the
feature-built `target/debug/odf-tool`, and a plain `cargo build`/`cargo test`
overwrites that binary with one that lacks the test-only subcommands:

```bash
cargo test --workspace --all-targets --locked
cargo build -p odf-tool --features protocol-test-operation
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest discover -s tests/host -t .
```

- Everything at once (there is no CI): `scripts/check.sh` runs fmt, clippy
  (with and without the test feature), a Windows `cargo check` of the read-side
  and validator crates, the Rust tests, the feature build and
  the host suite in the right order; `scripts/check.sh --msrv` adds the MSRV
  run. It takes over ten minutes.
- Single Rust test: `cargo test -p <crate> <test_name>` (for example `-p odf-validation`;
  the crate that owns the module, see ARCHITECTURE.md).
- Single host test: `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest tests.host.test_repair -v`
  (after the feature build).
- Format: `cargo fmt --all` (`cargo fmt --all --check` must pass).
- MSRV: `cargo +1.88.0 test --workspace --all-targets --locked` before changing
  dependencies or releasing. `rust-toolchain.toml` pins the development
  toolchain, which is not the MSRV.
- The Rust suite takes about two minutes and the host suite about six. Run
  them in the foreground with a long timeout; if memory is tight, use
  `RUST_TEST_THREADS=4 cargo test -j 6 ...`.
- If the host suite reports many failures within seconds, check the binary
  first (feature build, and an absolute path in `ODF_RS_TOOL_BINARY` if set)
  before suspecting a regression.

## Ground rules

- **The JSON protocol is a contract.** Request/response schemas, operation
  versions, diagnostic codes and other wire values are pinned by SHA-256 in
  the binary (`crates/odf-tool/build.rs`) and in `tests/protocol/contract.json`.
  Any change to them needs a `CHANGELOG.md` entry and the hash updates the
  tests ask for. Follow CONTRIBUTING's "How to add or change an operation"
  checklist; an old operation version is removed from the registry, not kept.
- **Determinism.** Outputs must not depend on the current time, random IDs,
  or local paths. Do not weaken a fail-closed check to make an input pass.
- **Fixtures are synthetic.** Real-world documents are never committed:
  `fixtures/real-world/corpus-lock.json` registers them by hash only, and the
  tests that use them skip unless `ODF_RS_REAL_WORLD_CORPUS` points at a
  checkout containing them. Do not regenerate a committed fixture whose bytes
  are pinned in a lock file.
- **Dependencies.** Justify every new crate; `Cargo.lock` is committed.
  `third-party/licenses/crates/` must match
  `cargo tree -e normal,build --target all` — see `third-party/README.md`.
- **Hygiene.** No absolute paths, usernames, hostnames or tokens in any
  committed file, log or fixture. Code, comments and docs are in English.
- **Process.** This is a normal engineering repository: a new feature is a
  short design note (in `docs/` or the commit/PR description) plus tests.
  Do not add review rounds, evidence folders or decision-record ceremony.

## Commits

English conventional commits: `type(scope): imperative subject`
(for example `fix(repair): keep style:map targets referenced`). One logical,
independently reviewable change per commit, with tests green at that commit.
Never commit `target/`, generated wheels or caches, or local profiles.
