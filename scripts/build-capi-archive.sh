#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Builds the odfvalidator-capi static library that C and C++ hosts link, from
# a committed tree, for x86_64 Linux.
#
#   scripts/build-capi-archive.sh <git-ref> <out-dir>
#
# Exports <git-ref> with `git archive` and builds it in a rockylinux:9
# container, the oldest glibc among the hosts' builders, with the toolchain
# that tree's rust-toolchain.toml names, installed by rustup. The build is
# `cargo build --release --locked -p odfvalidator-capi` for the target, with
# no `--features`: the test-only `panic-injection` feature must never ship,
# and the script fails if the archive holds its magic suffix.
#
# Writes into <out-dir>, which must be absent or empty:
#   libodfvalidator_capi.a  the archive, debug info stripped
#   odfvalidator.h          the header from the same tree
#   THIRD-PARTY-RUST.txt    the license texts of the third-party crates in
#                           the archive's normal dependency graph, from the
#                           tree's third-party/licenses/crates/
#   PROVENANCE.json         the commit, rustc, target, the system libraries
#                           to link (rustc's native-static-libs), and the
#                           SHA-256 of the archive and the header
#
# Needs docker, git, python3 and network access (rustup and crates.io).
# Fails on any error, leaving <out-dir> without a partial result.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <git-ref> <out-dir>" >&2
    exit 2
fi
ref="$1"
out="$2"

for tool in docker git python3 sha256sum tar; do
    if ! command -v "$tool" >/dev/null; then
        echo "missing prerequisite: $tool" >&2
        exit 2
    fi
done

cd "$(dirname "$0")/.."

target=x86_64-unknown-linux-gnu
image=rockylinux:9
crate=odfvalidator-capi
archive=libodfvalidator_capi.a
header=crates/odfvalidator-capi/include/odfvalidator.h
magic=odfv-inject-panic
cargo_command="cargo build --release --locked -p $crate --target $target"

commit="$(git rev-parse --verify --quiet "$ref^{commit}")" || {
    echo "not a commit: $ref" >&2
    exit 1
}

if [[ -e "$out" && -n "$(ls -A "$out")" ]]; then
    echo "output directory is not empty: $out" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/src" "$work/stage"
git archive --format=tar "$commit" | tar -x -C "$work/src"

channel="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$work/src/rust-toolchain.toml")"
if [[ -z "$channel" ]]; then
    echo "no toolchain channel in rust-toolchain.toml of $commit" >&2
    exit 1
fi
if [[ ! -f "$work/src/$header" ]]; then
    echo "$header is missing from $commit" >&2
    exit 1
fi

docker pull -q "$image" >/dev/null
image_digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")"

echo "==> building $crate at $commit with Rust $channel in $image_digest"
# RUSTFLAGS reaches only the target crates (`--target` is explicit), and
# --print=native-static-libs changes no code: it makes rustc name the system
# libraries a host must link along with the archive.
docker run --rm \
    -v "$work/src:/src:ro" \
    -v "$work/stage:/out" \
    -e CHANNEL="$channel" -e TARGET="$target" -e CRATE="$crate" \
    -e HOST_IDS="$(id -u):$(id -g)" \
    "$image_digest" bash -euo pipefail -c '
        dnf install -y -q --setopt=install_weak_deps=False gcc binutils >/dev/null
        curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs |
            sh -s -- -y -q --profile minimal --default-toolchain none --no-modify-path
        . "$HOME/.cargo/env"
        rustup toolchain install "$CHANNEL" --profile minimal --target "$TARGET"
        export RUSTUP_TOOLCHAIN="$CHANNEL" CARGO_TARGET_DIR=/build/target
        cd /src
        rustc -V >/out/rustc-version
        RUSTFLAGS=--print=native-static-libs \
            cargo build --release --locked -p "$CRATE" --target "$TARGET" 2>&1 |
            tee /out/cargo-build.log
        cp "$CARGO_TARGET_DIR/$TARGET/release/libodfvalidator_capi.a" /out/unstripped.a
        cp /out/unstripped.a /out/stripped.a
        strip --strip-debug /out/stripped.a
        # Members without symbols make nm print a line each; its exit
        # status still stops the script on a real failure.
        nm -g --defined-only /out/stripped.a >/out/symbols 2>/dev/null
        cargo tree -p "$CRATE" -e normal --target "$TARGET" --locked --offline \
            --prefix none --format "{p}" >/out/cargo-tree
        chown -R "$HOST_IDS" /out
    '

stage="$work/stage"
native_libs="$(sed -n 's/^note: native-static-libs: //p' "$stage/cargo-build.log" | tail -n 1)"
if [[ -z "$native_libs" ]]; then
    echo "rustc did not report native-static-libs" >&2
    exit 1
fi
rustc_version="$(cat "$stage/rustc-version")"
if [[ "$rustc_version" != "rustc $channel "* ]]; then
    echo "built with '$rustc_version', not the pinned $channel" >&2
    exit 1
fi

# L4: neither archive may contain the test-only panic-injection suffix.
for a in unstripped.a stripped.a; do
    hits="$(grep -a -c -- "$magic" "$stage/$a" || true)"
    if [[ "$hits" != 0 ]]; then
        echo "$a contains '$magic' ($hits lines): built with panic-injection?" >&2
        exit 1
    fi
done
for symbol in odfv_version odfv_validator_new odfv_validate_path odfv_report_free; do
    if ! grep -q " T $symbol\$" "$stage/symbols"; then
        echo "the archive does not define $symbol" >&2
        exit 1
    fi
done

# The license texts of the third-party crates linked in. Workspace members
# carry a path in `cargo tree` output and are this repository, not third
# party; their license is the repository's own, included first.
licenses="$stage/THIRD-PARTY-RUST.txt"
{
    printf 'Rust code in %s\n' "$archive"
    printf 'Built from odf-rs commit %s for %s.\n\n' "$commit" "$target"
    printf 'The odf-rs crates (MIT OR Apache-2.0):\n\n'
    cat "$work/src/LICENSE-MIT"
    printf '\n'
    cat "$work/src/LICENSE-APACHE"
} >"$licenses"
crates="$(sed -e 's/ (\*)$//' "$stage/cargo-tree" | grep -v ' (' | sort -u)"
if [[ -z "$crates" ]]; then
    echo "cargo tree listed no third-party crates" >&2
    exit 1
fi
while read -r name version; do
    dir="$work/src/third-party/licenses/crates/$name-${version#v}"
    if [[ ! -d "$dir" ]] || [[ -z "$(ls -A "$dir")" ]]; then
        echo "no license texts for $name $version in third-party/licenses/crates/" >&2
        exit 1
    fi
    {
        printf '\n%s\n%s %s\n' "$(printf '=%.0s' {1..78})" "$name" "${version#v}"
        for file in "$dir"/*; do
            printf '%s\n%s\n\n' "$(printf -- '-%.0s' {1..78})" "$(basename "$file")"
            cat "$file"
        done
    } >>"$licenses"
done <<<"$crates"

before="$(stat -c %s "$stage/unstripped.a")"
after="$(stat -c %s "$stage/stripped.a")"
mkdir -p "$out"
cp "$stage/stripped.a" "$out/$archive"
cp "$work/src/$header" "$out/odfvalidator.h"
cp "$licenses" "$out/THIRD-PARTY-RUST.txt"

COMMIT="$commit" REF="$ref" TAGS="$(git tag --points-at "$commit")" \
RUSTC="$rustc_version" TARGET="$target" CARGO_COMMAND="$cargo_command" \
NATIVE_LIBS="$native_libs" IMAGE="$image_digest" \
BEFORE="$before" AFTER="$after" \
ARCHIVE_SHA="$(sha256sum "$out/$archive" | cut -d' ' -f1)" \
HEADER_SHA="$(sha256sum "$out/odfvalidator.h" | cut -d' ' -f1)" \
CRATE_COUNT="$(wc -l <<<"$crates")" \
python3 - "$out/PROVENANCE.json" <<'EOF'
import json, os, sys
e = os.environ
record = {
    "odf_rs_commit": e["COMMIT"],
    "odf_rs_ref": e["REF"],
    "odf_rs_tags": e["TAGS"].split(),
    "rustc": e["RUSTC"],
    "target": e["TARGET"],
    "cargo_command": e["CARGO_COMMAND"],
    "builder_image": e["IMAGE"],
    "native_static_libs": e["NATIVE_LIBS"],
    "archive": "libodfvalidator_capi.a",
    "archive_sha256": e["ARCHIVE_SHA"],
    "archive_bytes": int(e["AFTER"]),
    "archive_bytes_before_strip_debug": int(e["BEFORE"]),
    "header": "odfvalidator.h",
    "header_sha256": e["HEADER_SHA"],
    "third_party_crates": int(e["CRATE_COUNT"]),
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(record, f, indent=2)
    f.write("\n")
EOF

echo "==> wrote $out"
echo "archive: $after bytes ($before before strip --strip-debug)"
echo "native-static-libs: $native_libs"
