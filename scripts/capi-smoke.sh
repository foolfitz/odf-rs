#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Smoke test of the odfvalidator C ABI from C, under valgrind.
#
#   scripts/capi-smoke.sh
#
# Runs the panic-injection unit tests, then builds the odfvalidator-capi
# static library in release twice (plain, and with the test-only
# `panic-injection` feature), links crates/odfvalidator-capi/tests/c/smoke.c
# against each with the system libraries rustc reports, and runs every case
# under `valgrind --error-exitcode=99 --leak-check=full` with
# scripts/valgrind-engine.supp, which covers only the possibly-lost blocks of
# the validation engine's process-wide regexes. A case passes only if it
# exits 0, valgrind reports zero errors and no definitely lost bytes, and the
# program wrote nothing to stderr.
#
# Separate from scripts/check.sh because it needs two more prerequisites: a C
# compiler (`cc`) and valgrind.
set -euo pipefail

cd "$(dirname "$0")/.."

for tool in cc valgrind python3; do
    if ! command -v "$tool" >/dev/null; then
        echo "missing prerequisite: $tool" >&2
        exit 2
    fi
done

step() { printf '\n==> %s\n' "$*"; }

crate=crates/odfvalidator-capi
target_dir="$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

step "panic-injection unit tests and clippy"
cargo test -p odfvalidator-capi --features panic-injection --locked
cargo clippy -p odfvalidator-capi --all-targets --features panic-injection --locked -- -D warnings

# build <name> [cargo arguments...]: release archive and smoke binary <name>.
build() {
    local name="$1" log libs
    shift
    log="$work/build-$name.log"
    step "release static library ($name)"
    cargo rustc -p odfvalidator-capi --release --locked --lib "$@" \
        -- --print native-static-libs 2>&1 | tee "$log"
    libs="$(sed -n 's/^note: native-static-libs: //p' "$log" | tail -n 1)"
    if [[ -z "$libs" ]]; then
        echo "rustc did not report native-static-libs" >&2
        exit 1
    fi
    cp "$target_dir/release/libodfvalidator_capi.a" "$work/$name.a"
    step "compile smoke.c ($name), linking: $libs"
    # $libs is a list of linker flags and must split into words.
    # shellcheck disable=SC2086
    cc -std=c11 -Wall -Wextra -Werror -pedantic -I "$crate/include" \
        "$crate/tests/c/smoke.c" "$work/$name.a" $libs -o "$work/smoke-$name"
}

build plain
build panic --features panic-injection

valid=fixtures/corpus/CORPUS-ODT-MIN.odt
invalid=fixtures/invalid/INVALID-SCHEMA-ODT.odt
non_ascii="$work/測試-ü.odt"
cp "$valid" "$non_ascii"
panic_path="$work/absent.odt.odfv-inject-panic"
# A ZIP whose mimetype is not an ODF media type.
not_odf="$work/not-odf.odt"
python3 - "$not_odf" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_STORED) as package:
    package.writestr("mimetype", "application/epub+zip")
EOF

failed=0

# run <label> <binary> <arguments...>
run() {
    local label="$1" binary="$2" vlog elog status=0
    shift 2
    vlog="$work/valgrind-$label.log"
    elog="$work/stderr-$label.log"
    step "case $label"
    valgrind --error-exitcode=99 --leak-check=full \
        --suppressions=scripts/valgrind-engine.supp --log-file="$vlog" \
        "$binary" "$@" 2>"$elog" || status=$?
    cat "$vlog"
    if [[ -s "$elog" ]]; then
        echo "stderr of $label:"
        cat "$elog"
    fi
    if [[ "$status" -ne 0 ]]; then
        echo "FAIL $label: exit status $status"
        failed=1
    elif ! grep -q 'ERROR SUMMARY: 0 errors' "$vlog"; then
        echo "FAIL $label: valgrind reported errors"
        failed=1
    elif ! grep -qE 'definitely lost: 0 bytes|All heap blocks were freed' "$vlog"; then
        echo "FAIL $label: valgrind reported definitely lost bytes"
        failed=1
    elif [[ -s "$elog" ]]; then
        # A caught panic, on the caller's thread or the validator's own,
        # prints nothing; neither does a passing case.
        echo "FAIL $label: $(wc -c <"$elog") bytes on stderr"
        failed=1
    else
        echo "PASS $label"
    fi
}

run valid "$work/smoke-plain" expect valid "$valid"
run invalid "$work/smoke-plain" expect invalid "$invalid"
run not-odf "$work/smoke-plain" expect not-odf "$not_odf" ODF_MIMETYPE_NOT_ODF
run non-ascii-path "$work/smoke-plain" same "$valid" "$non_ascii"
run api "$work/smoke-plain" api "$valid"
run threads "$work/smoke-plain" threads "$valid"
# Without the feature the magic suffix is an ordinary, missing file.
run no-injection-by-default "$work/smoke-plain" \
    expect undetermined "$panic_path" ODF_VALIDATOR_FAILURE
run panic-injection "$work/smoke-panic" \
    panic-then-valid "$panic_path" "$valid"

if [[ "$failed" -ne 0 ]]; then
    step "C ABI smoke test FAILED"
    exit 1
fi
step "C ABI smoke test passed"
