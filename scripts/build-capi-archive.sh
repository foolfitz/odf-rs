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
#   libodfvalidator_capi.a     the archive, debug info stripped, member
#                              headers without timestamps (strip -D)
#   odfvalidator.h             the header from the same tree
#   THIRD-PARTY-RUST.txt       the license texts of the third-party crates in
#                              the archive's normal dependency graph, from the
#                              tree's third-party/licenses/crates/ (for a crate
#                              taken from git, also its repository, revision
#                              and UPSTREAM-SOURCE.json), then those
#                              of the Rust standard library: the toolchain's
#                              license files and, from the tree's
#                              third-party/licenses/rust-std/<channel>/, the
#                              crates the toolchain's notice does not list;
#                              last, the OASIS OpenDocument and W3C MathML
#                              schemas the archive embeds
#   THIRD-PARTY-RUST-STD.html  the toolchain's notice for the standard
#                              library (share/doc/rust/COPYRIGHT-library.html)
#   PROVENANCE.json            the commit, rustc, target, the system libraries
#                              to link (rustc's native-static-libs), strip's
#                              version, the SHA-256 of the archive, the
#                              header and the two notices, the schema lock
#                              revision, the assetIds of the embedded
#                              schemas, and the repository and revision of
#                              each crate taken from git
#
# Each line of `cargo tree` for the archive is one of four forms: a registry
# crate, a workspace member (a path inside the exported tree), a proc-macro
# (run by the compiler, not linked; a workspace one also carries its path),
# or a crate taken from git. Registry and git crates are third party; any
# other form fails the script. Every package Cargo.lock takes from git must
# be pinned to a full revision and have, in its
# third-party/licenses/crates/<name>-<version>/, an UPSTREAM-SOURCE.json with
# the same crate, version, repository and revision, and at least one license
# text besides it; that is checked before the build, and the script names
# the crate when it fails.
#
# Every standard library crate in the archive must be covered by one of: the
# in-tree list below, the toolchain's notice, or rust-std/<channel>/; the
# script fails and names any that is not.
#
# A schema of the tree's schemas/schema-lock.json counts as embedded when its
# complete bytes occur in the archive. The schema section names each embedded
# schema and reproduces the file's first XML comment unchanged. The script
# fails unless the notice holds every embedded schema's SHA-256 and first
# comment, and unless every RELAX NG namespace declaration in the archive
# lies inside an occurrence of a locked schema's bytes (which catches an
# uncompressed XML-syntax schema that is not in the lock). It does not see a
# compressed schema or one in another syntax, so it is no guarantee that the
# archive holds no other schema.
#
# <git-ref> must hold this script as it is in the working tree, so that the
# commit PROVENANCE.json names also pins how the archive was built.
#
# Needs docker, git, python3 and network access (rustup, crates.io, and
# github.com for the crates taken from git).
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
if ! git diff --quiet "$commit" -- scripts/build-capi-archive.sh; then
    echo "scripts/build-capi-archive.sh differs from the one in $commit" >&2
    exit 1
fi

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

# The packages Cargo.lock takes from git, each checked against its
# UPSTREAM-SOURCE.json; one "<name> <version> <url> <rev>" line each.
python3 - "$work/src/Cargo.lock" "$work/src/third-party/licenses/crates" \
    "$work/git-sources" <<'EOF'
import json, os, re, sys
lock_path, crates_root, out_path = sys.argv[1:4]
pinned = re.compile(r"^git\+(https://[^?#\s]+)\?rev=([0-9a-f]{40})#([0-9a-f]{40})$")
found, problems = [], []
for block in open(lock_path, encoding="utf-8").read().split("[[package]]")[1:]:
    fields = dict(re.findall(r'^(name|version|source) = "([^"]*)"$', block, re.M))
    source = fields.get("source", "")
    if not source.startswith("git+"):
        continue
    name, version = fields["name"], fields["version"]
    match = pinned.match(source)
    if not match or match.group(2) != match.group(3):
        problems.append(f"{name} {version}: taken from git without a full pinned revision: {source}")
        continue
    url, rev = match.group(1), match.group(2)
    record_path = os.path.join(crates_root, f"{name}-{version}", "UPSTREAM-SOURCE.json")
    if not os.path.isfile(record_path):
        problems.append(f"{name} {version}: third-party/licenses/crates/{name}-{version}/"
                        "UPSTREAM-SOURCE.json is missing")
        continue
    record = json.load(open(record_path, encoding="utf-8"))
    for key, want in (("crate", name), ("version", version), ("git", url), ("rev", rev)):
        if record.get(key) != want:
            problems.append(f"{name} {version}: UPSTREAM-SOURCE.json has {key} "
                            f"{record.get(key)!r}, Cargo.lock has {want!r}")
    # The source record is not a license text.
    if not set(os.listdir(os.path.dirname(record_path))) - {"UPSTREAM-SOURCE.json"}:
        problems.append(f"{name} {version}: third-party/licenses/crates/{name}-{version}/ "
                        "holds no license text besides UPSTREAM-SOURCE.json")
    found.append(f"{name} {version} {url} {rev}")
if problems:
    sys.exit("\n".join(problems))
with open(out_path, "w", encoding="utf-8") as out:
    out.write("".join(line + "\n" for line in found))
print(f"packages taken from git: {len(found)}")
EOF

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
        sysroot="$(rustc --print sysroot)"
        doc="$sysroot/share/doc/rust"
        cp "$doc/COPYRIGHT-library.html" /out/THIRD-PARTY-RUST-STD.html
        mkdir /out/std-licenses
        for f in Apache-2.0.txt MIT.txt BSD-2-Clause.txt Unicode-3.0.txt \
            LLVM-exception.txt NCSA.txt; do
            cp "$doc/licenses/$f" /out/std-licenses/
        done
        ls "$sysroot/lib/rustlib/$TARGET/lib" >/out/sysroot-libs
        strip --version | sed -n 1p >/out/strip-version
        RUSTFLAGS=--print=native-static-libs \
            cargo build --release --locked -p "$CRATE" --target "$TARGET" 2>&1 |
            tee /out/cargo-build.log
        cp "$CARGO_TARGET_DIR/$TARGET/release/libodfvalidator_capi.a" /out/unstripped.a
        cp /out/unstripped.a /out/stripped.a
        strip --strip-debug -D /out/stripped.a
        ar t /out/stripped.a >/out/members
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
# party; their license is the repository's own, included first. Proc-macros
# run in the compiler and are not linked.
licenses="$stage/THIRD-PARTY-RUST.txt"
rule() { printf -- "$1%.0s" {1..78}; }
{
    printf 'Rust code in %s\n' "$archive"
    printf 'Built from odf-rs commit %s for %s.\n\n' "$commit" "$target"
    printf 'The odf-rs crates (MIT OR Apache-2.0):\n\n'
    cat "$work/src/LICENSE-MIT"
    printf '\n'
    cat "$work/src/LICENSE-APACHE"
} >"$licenses"
cat >"$work/classify.py" <<'CLASSIFY'
import re, sys

tree_path, root, git_path, out_path = sys.argv[1:5]
pinned = {}
for line in open(git_path, encoding="utf-8"):
    name, version, url, rev = line.split()
    pinned[(name, version)] = (url, rev)
forms = (
    ("registry", re.compile(r"^(\S+) v(\S+)$")),
    ("proc-macro", re.compile(r"^(\S+) v(\S+) \(proc-macro\)(?: \((/[^()]*)\))?$")),
    ("workspace", re.compile(r"^(\S+) v(\S+) \((/[^()]*)\)$")),
    ("git", re.compile(r"^(\S+) v(\S+) \((https://[^?#()\s]+)\?rev=([0-9a-f]{40})#([0-9a-f]+)\)$")),
)
seen = {kind: set() for kind, _ in forms}
third_party, unknown = set(), []
for raw in open(tree_path, encoding="utf-8"):
    line = raw.rstrip("\n")
    if line.endswith(" (*)"):
        line = line[:-4]
    for kind, pattern in forms:
        match = pattern.match(line)
        if match:
            break
    else:
        unknown.append(line)
        continue
    name, version = match.group(1), match.group(2)
    path = match.group(3) if kind in ("workspace", "proc-macro") else None
    if (kind == "workspace" or path) and not (path == root or path.startswith(root + "/")):
        unknown.append(line + "  [a path outside the exported tree]")
        continue
    if kind == "git":
        url, rev, short = match.group(3), match.group(4), match.group(5)
        if pinned.get((name, version)) != (url, rev) or not rev.startswith(short):
            unknown.append(line + "  [not the git source Cargo.lock pins]")
            continue
        third_party.add(f"{name} {version} git {url} {rev}")
    elif kind == "registry":
        third_party.add(f"{name} {version}")
    seen[kind].add(line)
print("cargo tree: " + ", ".join(f"{kind} {len(lines)}" for kind, lines in seen.items()))
if unknown:
    sys.exit("cargo tree lines of no known form:\n" + "\n".join(unknown))
if not third_party:
    sys.exit("cargo tree listed no third-party crates")
with open(out_path, "w", encoding="utf-8") as out:
    out.write("".join(line + "\n" for line in sorted(third_party)))
CLASSIFY
python3 "$work/classify.py" "$stage/cargo-tree" /src "$work/git-sources" "$stage/crates"
crates="$(cat "$stage/crates")"
while read -r name version kind url rev; do
    dir="$work/src/third-party/licenses/crates/$name-$version"
    if [[ ! -d "$dir" ]] || [[ -z "$(ls -A -I UPSTREAM-SOURCE.json "$dir")" ]]; then
        echo "no license texts for $name $version in third-party/licenses/crates/" >&2
        exit 1
    fi
    {
        printf '\n%s\n%s %s\n' "$(rule =)" "$name" "$version"
        if [[ "$kind" == git ]]; then
            printf 'Taken from %s at revision %s; see UPSTREAM-SOURCE.json below.\n' \
                "$url" "$rev"
        fi
        for file in "$dir"/*; do
            printf '%s\n%s\n\n' "$(rule -)" "$(basename "$file")"
            cat "$file"
        done
    } >>"$licenses"
done <<<"$crates"

# Which standard library crates the archive holds, and where each one's
# notice is. A member named <crate>-<hash>.* comes from the sysroot when the
# sysroot has lib<crate>-<hash>.rlib; the hash, not the name, decides, since
# the standard library and the registry can each bring their own cfg-if,
# hashbrown, libc or memchr. Members named <hash>-*.o are compiler-rt objects
# from compiler_builtins. A source path /rust/deps/<crate>-<version>/ in the
# archive names the version that was built; rodata packs strings without
# separators, so only a path component that ends in '/' and holds a whole
# version counts.
std_licenses="$work/src/third-party/licenses/rust-std/$channel"
{ grep -a -o '/rust/deps/[A-Za-z0-9_.+-]*/' "$stage/stripped.a" || true; } |
    sort -u >"$stage/deps-strings"
python3 - "$stage/members" "$stage/sysroot-libs" "$stage/THIRD-PARTY-RUST-STD.html" \
    "$std_licenses" "$stage/deps-strings" "$stage/std-added" <<'EOF'
import os, re, sys
members_file, libs_file, html_file, added_root, deps_file, added_out = sys.argv[1:7]
IN_TREE = {"alloc", "core", "std", "panic_unwind", "unwind", "std_detect",
           "compiler_builtins", "rustc_std_workspace_alloc", "rustc_std_workspace_core"}
norm = lambda name: name.replace("-", "_")
split = re.compile(r"^(.+?)-(\d[^\s<]*)$")
rust_member = re.compile(r"^(.+)-([0-9a-f]{16})\..*$")
rt_member = re.compile(r"^[0-9a-f]{16}-.*\.o$")
dep_path = re.compile(r"^/rust/deps/(.+?)-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)/$")

members = open(members_file).read().split()
odd = [m for m in members if not (rust_member.match(m) or rt_member.match(m))]
if odd:
    sys.exit("archive members of no known form: " + ", ".join(odd))
compiler_rt = sum(1 for m in members if not rust_member.match(m))
prefixes = {rust_member.match(m).group(1, 2) for m in members if rust_member.match(m)}
rlibs = set()
for lib in open(libs_file).read().split():
    m = re.match(r"^lib(.+)-([0-9a-f]{16})\.rlib$", lib)
    if m:
        rlibs.add(m.group(1, 2))
std_side = sorted({name for name, digest in rlibs & prefixes})

def versions(pairs):
    found = {}
    for name, version in pairs:
        found.setdefault(norm(name), set()).add(version)
    return found

html = versions(split.match(t.strip()).group(1, 2)
                for t in re.findall("\U0001F4E6 ([^<\n]+)", open(html_file, encoding="utf-8").read())
                if split.match(t.strip()))
added = {}
if os.path.isdir(added_root):
    for entry in sorted(os.listdir(added_root)):
        m = split.match(entry)
        path = os.path.join(added_root, entry)
        if m and os.path.isdir(path) and os.listdir(path):
            added.setdefault(norm(m.group(1)), []).append((m.group(2), entry))
deps = versions(dep_path.match(d).group(1, 2)
                for d in open(deps_file).read().split() if dep_path.match(d))

counts = {"in-tree": 0, "toolchain notice": 0, "rust-std": 0}
uncovered, mismatched, used, checked = [], [], [], []
for name in std_side:
    key = norm(name)
    if key in IN_TREE:
        counts["in-tree"] += 1
        allowed = None
    elif key in html:
        counts["toolchain notice"] += 1
        allowed = html[key]
    elif len(added.get(key, [])) == 1:
        counts["rust-std"] += 1
        version, entry = added[key][0]
        allowed = {version}
        used.append(entry)
    else:
        uncovered.append(name)
        continue
    if allowed is not None and key in deps:
        checked.append(name)
        if not deps[key] <= allowed:
            mismatched.append(f"{name} (archive {sorted(deps[key])}, notice {sorted(allowed)})")
print("standard library crates: " + ", ".join(f"{k} {v}" for k, v in counts.items())
      + f"; compiler-rt objects {compiler_rt}")
print("versions checked against /rust/deps/ paths: " + (", ".join(checked) or "none"))
if uncovered:
    sys.exit("standard library crates without a notice: " + ", ".join(uncovered))
if mismatched:
    sys.exit("standard library crates whose version differs from the notice: "
             + "; ".join(mismatched))
with open(added_out, "w") as f:
    f.write("".join(entry + "\n" for entry in used))
EOF

# The standard library's part of THIRD-PARTY-RUST.txt.
{
    printf '\n%s\nRust standard library\n%s\n' "$(rule =)" "$(rule -)"
    printf '%s\n\n' "$rustc_version"
    printf 'The notices of the Rust standard library linked into %s are in\n' "$archive"
    printf 'THIRD-PARTY-RUST-STD.html, the toolchain'"'"'s own COPYRIGHT-library.html.\n'
    printf 'The license texts it refers to follow, then those of the crates it does\n'
    printf 'not list.\n'
    for file in "$stage"/std-licenses/*; do
        printf '\n%s\n%s\n\n' "$(rule -)" "$(basename "$file")"
        cat "$file"
    done
    while read -r entry; do
        printf '\n%s\n%s %s\n' "$(rule =)" "${entry%-*}" "${entry##*-}"
        for file in "$std_licenses/$entry"/*; do
            printf '%s\n%s\n\n' "$(rule -)" "$(basename "$file")"
            cat "$file"
        done
    done <"$stage/std-added"
} >>"$licenses"

# The OASIS and W3C schemas embedded in the archive. The program below
# runs twice: `notice` appends the section to THIRD-PARTY-RUST.txt and lists
# the embedded assetIds; `check` reads both files back.
cat >"$work/schemas.py" <<'SCHEMAS'
import json, os, re, sys

mode, lock_path, src_root, archive_path, notice_path = sys.argv[1:6]
lock = json.load(open(lock_path, encoding="utf-8"))
archive = open(archive_path, "rb").read()
rule = lambda char: char * 78
embedded = []
for asset in lock["assets"]:
    data = open(os.path.join(src_root, asset["localPath"]), "rb").read()
    if data not in archive:
        continue
    start = data.find(b"<!--")
    end = data.find(b"-->", start + 4) if start >= 0 else -1
    if end < 0:
        sys.exit(f"{asset['assetId']} has no XML comment")
    embedded.append((asset, data[start:end + 3].decode("utf-8")))

# The W3C license must accompany the schemas. Keep CRLF inside the
# original W3C comments when checking the notice, too.
w3c = ""
if any(asset["license"] == "W3C" for asset, _ in embedded):
    with open(os.path.join(src_root, "third-party/licenses/w3c/W3C-2002.txt"),
              encoding="utf-8") as license_file:
        w3c = license_file.read()
    if not w3c.strip():
        sys.exit("empty W3C license")

if mode == "notice":
    with open(notice_path, "a", encoding="utf-8") as notice:
        notice.write(f"\n{rule('=')}\nOASIS OpenDocument and W3C MathML schemas\n{rule('-')}\n")
        notice.write(
            "The RELAX NG schemas below are published by OASIS and W3C and\n"
            "embedded in libodfvalidator_capi.a. Each is listed with its entry in\n"
            f"schemas/schema-lock.json (lock revision {lock['lockRevision']}), then the\n"
            "first XML comment of the schema file, reproduced unchanged.\n")
        if not embedded:
            notice.write("\nThe archive embeds none of them.\n")
        for asset, comment in embedded:
            notice.write(f"\n{rule('-')}\n")
            for key in ("assetId", "odfVersion", "role", "sourceUrl", "sha256", "license"):
                if asset[key] is not None:
                    notice.write(f"{key}: {asset[key]}\n")
            notice.write(f"\n{comment}\n")
        if w3c:
            notice.write(f"\n{rule('-')}\n{w3c}")
    with open(sys.argv[6], "w", encoding="utf-8") as ids:
        ids.write("".join(asset["assetId"] + "\n" for asset, _ in embedded))
elif mode == "check":
    notice = open(notice_path, encoding="utf-8", newline="").read()
    unnoticed = [asset["assetId"] for asset, comment in embedded
                 if asset["sha256"] not in notice or comment not in notice
                 or (asset["license"] == "W3C" and w3c not in notice)]
    # Every occurrence of every locked schema's bytes, as [start, end).
    ranges = []
    for asset in lock["assets"]:
        data = open(os.path.join(src_root, asset["localPath"]), "rb").read()
        at = archive.find(data)
        while at >= 0:
            ranges.append((at, at + len(data)))
            at = archive.find(data, at + 1)
    # A RELAX NG namespace declaration, quoted either way, with or without
    # white space around the "=". Compressed schemas, and schemas in another
    # syntax, are not seen.
    declarations = list(re.finditer(
        rb'xmlns(?::[A-Za-z_][A-Za-z0-9._-]*)?\s*=\s*["\']http://relaxng\.org/ns/structure/1\.0["\']',
        archive))
    outside = [match for match in declarations
               if not any(start <= match.start() and match.end() <= end for start, end in ranges)]
    print(f"embedded schemas: {len(embedded)}; occurrences: {len(ranges)}; "
          f"RELAX NG namespace declarations: {len(declarations)}, outside them: {len(outside)}")
    failed = False
    if unnoticed:
        print("embedded schemas missing from the notice: " + ", ".join(unnoticed),
              file=sys.stderr)
        failed = True
    for match in outside:
        before = archive[max(0, match.start() - 60):match.start()]
        after = archive[match.end():match.end() + 60]
        print(f"a RELAX NG namespace declaration at offset {match.start()} is outside "
              f"every locked schema: {before!r} {match.group()!r} {after!r}", file=sys.stderr)
        failed = True
    sys.exit(1 if failed else 0)
else:
    sys.exit(f"unknown mode: {mode}")
SCHEMAS
python3 "$work/schemas.py" notice "$work/src/schemas/schema-lock.json" "$work/src" \
    "$stage/stripped.a" "$licenses" "$stage/embedded-schemas"
python3 "$work/schemas.py" check "$work/src/schemas/schema-lock.json" "$work/src" \
    "$stage/stripped.a" "$licenses"
lock_revision="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["lockRevision"])' \
    "$work/src/schemas/schema-lock.json")"

before="$(stat -c %s "$stage/unstripped.a")"
after="$(stat -c %s "$stage/stripped.a")"
mkdir -p "$out"
cp "$stage/stripped.a" "$out/$archive"
cp "$work/src/$header" "$out/odfvalidator.h"
cp "$licenses" "$out/THIRD-PARTY-RUST.txt"
cp "$stage/THIRD-PARTY-RUST-STD.html" "$out/THIRD-PARTY-RUST-STD.html"

COMMIT="$commit" REF="$ref" TAGS="$(git tag --points-at "$commit")" \
RUSTC="$rustc_version" TARGET="$target" CARGO_COMMAND="$cargo_command" \
NATIVE_LIBS="$native_libs" IMAGE="$image_digest" \
BEFORE="$before" AFTER="$after" \
ARCHIVE_SHA="$(sha256sum "$out/$archive" | cut -d' ' -f1)" \
HEADER_SHA="$(sha256sum "$out/odfvalidator.h" | cut -d' ' -f1)" \
NOTICE_SHA="$(sha256sum "$out/THIRD-PARTY-RUST.txt" | cut -d' ' -f1)" \
STD_NOTICE_SHA="$(sha256sum "$out/THIRD-PARTY-RUST-STD.html" | cut -d' ' -f1)" \
STRIP="$(cat "$stage/strip-version")" \
CRATE_COUNT="$(wc -l <<<"$crates")" \
GIT_CRATES="$(grep ' git ' <<<"$crates" || true)" \
LOCK_REVISION="$lock_revision" \
EMBEDDED_SCHEMAS="$(cat "$stage/embedded-schemas")" \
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
    "third_party_notice": "THIRD-PARTY-RUST.txt",
    "third_party_notice_sha256": e["NOTICE_SHA"],
    "std_notice": "THIRD-PARTY-RUST-STD.html",
    "std_notice_sha256": e["STD_NOTICE_SHA"],
    "strip": e["STRIP"],
    "third_party_crates": int(e["CRATE_COUNT"]),
    "schema_lock_revision": e["LOCK_REVISION"],
    "embedded_schema_assets": e["EMBEDDED_SCHEMAS"].split(),
    "git_dependencies": [
        {"crate": name, "version": version, "git": url, "rev": rev}
        for name, version, _, url, rev in (line.split() for line in e["GIT_CRATES"].splitlines())
    ],
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(record, f, indent=2)
    f.write("\n")
EOF

echo "==> wrote $out"
echo "archive: $after bytes ($before before strip --strip-debug -D)"
echo "native-static-libs: $native_libs"
