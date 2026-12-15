#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Local quality gate. There is no CI; run this before committing a change to
# dependencies, the protocol, or anything you intend to release.
#
#   scripts/check.sh           formatting, clippy, Windows check, Rust tests, host tests
#   scripts/check.sh --msrv    additionally run the Rust tests on the MSRV toolchain
#
# Steps run in a fixed order: the host suite needs the feature-built odf-tool,
# which a plain `cargo test` would overwrite.
set -euo pipefail

cd "$(dirname "$0")/.."

msrv=false
for arg in "$@"; do
    case "$arg" in
        --msrv) msrv=true ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

step() { printf '\n==> %s\n' "$*"; }

step "cargo fmt --check"
cargo fmt --all --check

step "cargo clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "cargo clippy (protocol-test-operation feature)"
cargo clippy --workspace --all-targets --locked --features odf-tool/protocol-test-operation -- -D warnings

# The read-side crates and the validator crates carry no platform-specific
# code; keep them building for Windows. odf-core and odf-tool are Linux-only
# (openat2 via rustix).
step "cargo check for Windows (read-side and validator crates)"
cargo check --target x86_64-pc-windows-msvc --locked -p odf-package -p odf-xml -p odf-relaxng -p odf-validation -p odf-projection -p odfvalidator -p odfvalidator-capi

step "Rust tests"
cargo test --workspace --all-targets --locked

if "$msrv"; then
    msrv_version="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"
    # rustup names installed toolchains with a patch component (1.88 -> 1.88.0).
    [[ "$msrv_version" =~ ^[0-9]+\.[0-9]+$ ]] && msrv_version="${msrv_version}.0"
    step "Rust tests on MSRV ${msrv_version}"
    cargo "+${msrv_version}" test --workspace --all-targets --locked
fi

step "feature build for the host suite"
cargo build -p odf-tool --features protocol-test-operation

step "host tests"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest discover -s tests/host -t .

step "all checks passed"
