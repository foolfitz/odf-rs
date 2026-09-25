#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the automatic-style repair pipeline: deduplicate, converge, delete.

The repair protocol accepts one operation per request, so sequencing belongs
in a caller outside the protocol. This driver runs each operation for every
style family declared by the live registry entry and emits one JSON report.

The three operation names and their order are deliberately fixed in
``PIPELINE``. Deduplication must run before convergence so duplicate-name
preconditions no longer block convergence in those families. Convergence must
run before deletion because it can leave definitions without users. Versions,
style families, and document families are derived from
``schemas/operations/registry.json`` rather than copied into the driver.

``KNOWN_PRODUCTION_REPAIR_OPS`` pins the live production repair set. If that
set changes, the driver exits with status 2 before running a step and asks for
an explicit pipeline placement or exclusion. This guard only ensures that
someone reviews the change. Adding a new name to the pinned set without adding
it to ``PIPELINE`` would still run the old steps silently: the guard prevents
an omission, but it cannot decide whether a placement or exclusion is sound.

Each step consumes the last successful commit output. A failed step leaves the
current document unchanged and does not stop later steps, since a normal
outcome is that a document has nothing for one family to repair.

Outputs keep the source parent directory name. For example, ``.../14/I.odt``
becomes ``<out-dir>/14/I.odt``. The driver refuses inputs whose parent-name and
filename pairs collide because they cannot be distinguished by this rule.

Exit status 0 means all requested pipelines ran, even if individual repair
steps failed. Status 1 means the driver could not run or decode the tool
(missing binary, timeout, or non-JSON output), or the tool reported a failure
of its own: an error in the protocol's ``tool`` category, such as
``TOOL_SCHEMA_ASSET_FAILURE`` from a binary built against other assets. Such a
step says nothing about the document, so it must not pass as a step that
merely had nothing to repair. The report is still written. Status 2 means a
guard refused the request before any repair step ran.

Examples::

    tools/repair_pipeline.py --print-steps
    tools/repair_pipeline.py --binary target/release/odf-tool --assets . \
        --out-dir /tmp/repaired --json report.json a/doc.odt b/doc.odt
"""

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile


sys.dont_write_bytecode = True

REGISTRY_REL = "schemas/operations/registry.json"
OUTPUT_REL = "output/fixed.odt"

# This order expresses the repair strategy; it cannot be derived from metadata.
PIPELINE = (
    "delete_duplicate_automatic_style_definitions",
    "converge_duplicate_automatic_styles",
    "delete_unused_automatic_styles",
)

# The pipeline is the automatic-style chain: deduplication clears the
# duplicate-name precondition, convergence removes users, and deletion then
# removes unused definitions. The named-style repairs are independent, while
# bind_document_settings and disable_external_leading_under_word_grid_metrics
# rewrite settings.xml and complete_layout_grid fills a page-layout declaration
# in styles.xml. None of them has a dependency on that chain, so imposing an
# order would be arbitrary; all five run on their own.
# Any change to this set must force a review of that placement or exclusion.
KNOWN_PRODUCTION_REPAIR_OPS = frozenset(
    {
        "delete_duplicate_automatic_style_definitions",
        "converge_duplicate_automatic_styles",
        "delete_unused_automatic_styles",
        "delete_unused_converted_named_styles",
        "rename_converted_named_styles",
        "bind_document_settings",
        "complete_layout_grid",
        "disable_external_leading_under_word_grid_metrics",
    }
)


class PipelineRefused(Exception):
    """A fail-closed guard prevented the pipeline from starting."""


def sha256_file(path):
    """Return the lowercase SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_registry(repo_root):
    """Load the operation registry below ``repo_root``."""
    registry_path = pathlib.Path(repo_root) / REGISTRY_REL
    with open(registry_path, encoding="utf-8") as handle:
        return json.load(handle)


def live_production_repair_operations(registry):
    """Return live production repair entries keyed by operation name."""
    live = {}
    for entry in registry.get("repairOperations", []):
        if entry.get("production") is not True:
            continue
        name = entry.get("name")
        if name in live:
            raise PipelineRefused(
                f"registry has more than one production entry for {name!r}; "
                "the live version is ambiguous"
            )
        live[name] = entry
    return live


def derive_steps(registry):
    """Derive ordered (operation, version, style family, document family) steps."""
    live = live_production_repair_operations(registry)
    observed = frozenset(live)
    if observed != KNOWN_PRODUCTION_REPAIR_OPS:
        added = sorted(observed - KNOWN_PRODUCTION_REPAIR_OPS)
        removed = sorted(KNOWN_PRODUCTION_REPAIR_OPS - observed)
        raise PipelineRefused(
            "the production repair set changed "
            f"(added {added}, removed {removed}); explicitly place each changed "
            "operation in PIPELINE or exclude it, then update "
            "KNOWN_PRODUCTION_REPAIR_OPS"
        )

    steps = []
    for name in PIPELINE:
        entry = live[name]
        version = entry.get("operationVersion")
        if not isinstance(version, int):
            raise PipelineRefused(
                f"{name} has a non-integer operationVersion: {version!r}"
            )

        families = entry.get("styleFamily")
        if not isinstance(families, list) or not families:
            raise PipelineRefused(
                f"{name} v{version} has no non-empty styleFamily list: "
                f"{families!r}"
            )

        document_family = entry.get("documentFamily")
        if isinstance(document_family, str):
            document_families = (document_family,)
        elif (
            isinstance(document_family, list)
            and document_family
            and all(isinstance(value, str) and value for value in document_family)
            and len(set(document_family)) == len(document_family)
        ):
            document_families = tuple(document_family)
        else:
            raise PipelineRefused(
                f"{name} v{version} has no valid documentFamily value: "
                f"{document_family!r}"
            )

        for family in families:
            if not isinstance(family, str) or not family:
                raise PipelineRefused(
                    f"{name} v{version} has an invalid styleFamily member: "
                    f"{family!r}"
                )
            steps.append((name, version, family, document_families))
    return steps


def displayed_document_family(document_families):
    """Keep single-family report rows compact while exposing wider fences."""
    if len(document_families) == 1:
        return document_families[0]
    return list(document_families)


def source_document_family(source):
    """Read the package MIME entry and return the request family it declares."""
    media_types = {
        "application/vnd.oasis.opendocument.text": "text",
        "application/vnd.oasis.opendocument.presentation": "presentation",
    }
    try:
        with zipfile.ZipFile(source) as archive:
            media_type = archive.read("mimetype").decode("ascii")
    except (OSError, KeyError, UnicodeDecodeError, zipfile.BadZipFile) as error:
        raise PipelineRefused(
            f"cannot determine the document family for {source}: {type(error).__name__}"
        ) from error
    family = media_types.get(media_type)
    if family is None:
        raise PipelineRefused(
            f"the pipeline does not support package media type {media_type!r} for {source}"
        )
    return family


def output_relative(source):
    """Return an output path that retains the source parent directory name."""
    path = pathlib.Path(source)
    parent_name = path.parent.name
    if parent_name:
        return pathlib.Path(parent_name) / path.name
    return pathlib.Path(path.name)


def repair_request(
    source_sha,
    operation,
    version,
    family,
    document_family,
    mode,
    validation_profile,
    plan_sha=None,
):
    """Build one single-operation repair request."""
    request = {
        "action": "repair",
        "protocolVersion": 1,
        "requestId": f"repair-pipeline-{mode}",
        "source": "doc.odt",
        "expectedSourceSha256": source_sha,
        "output": OUTPUT_REL,
        "operations": [
            {
                "name": operation,
                "operationVersion": version,
                "target": {
                    "documentFamily": document_family,
                    "scope": "document",
                    "styleFamily": family,
                },
                "arguments": {},
            }
        ],
        "options": {
            "validationProfile": validation_profile,
            "odfVersion": None,
            "mode": mode,
        },
    }
    if plan_sha:
        request["expectedPlanSha256"] = plan_sha
    return request


def invoke(binary, workspace, assets, request, timeout):
    """Invoke ``odf-tool protocol`` and convert transport failures to rows."""
    payload = json.dumps(
        request, ensure_ascii=False, separators=(",", ":")
    ).encode()
    try:
        process = subprocess.run(
            [
                str(binary),
                "protocol",
                "--workspace",
                str(workspace),
                "--assets",
                str(assets),
            ],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"status": "driver-error", "driverError": "TimeoutExpired"}
    except OSError as error:
        detail = error.strerror or str(error)
        return {
            "status": "driver-error",
            "driverError": f"{type(error).__name__}: {detail}",
        }

    try:
        return json.loads(process.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        return {
            "status": "driver-error",
            "driverError": type(error).__name__,
            "stderrTail": process.stderr.decode("utf-8", "replace")[-400:],
        }


def outcome(response):
    """Keep the report fields that identify a repair result."""
    error = response.get("error") or {}
    result = response.get("result") or {}
    operations = result.get("operations") or []
    first = operations[0] if operations else {}
    return {
        "status": response.get("status"),
        "errorCode": error.get("code"),
        "errorCategory": error.get("category"),
        "errorMessage": error.get("message"),
        "metric": first.get("metric"),
        "driverError": response.get("driverError"),
    }


def run_step(
    binary,
    assets,
    source_path,
    operation,
    version,
    family,
    document_family,
    scratch,
    validation_profile,
    timeout,
):
    """Run one plan/commit pair and return its report row and output path."""
    workspace = pathlib.Path(tempfile.mkdtemp(prefix="ws-", dir=scratch))
    row = {
        "operation": operation,
        "operationVersion": version,
        "styleFamily": family,
        "documentFamily": document_family,
        "inputSha256": None,
    }
    try:
        staged = workspace / "doc.odt"
        shutil.copyfile(source_path, staged)
        source_sha = sha256_file(staged)
        row["inputSha256"] = source_sha
        (workspace / OUTPUT_REL).parent.mkdir(parents=True, exist_ok=True)

        response = invoke(
            binary,
            workspace,
            assets,
            repair_request(
                source_sha,
                operation,
                version,
                family,
                document_family,
                "plan",
                validation_profile,
            ),
            timeout,
        )
        row["plan"] = outcome(response)
        if response.get("status") != "success":
            row["succeeded"] = False
            return row, None

        plan_sha = (response.get("result") or {}).get("planSha256")
        response = invoke(
            binary,
            workspace,
            assets,
            repair_request(
                source_sha,
                operation,
                version,
                family,
                document_family,
                "commit",
                validation_profile,
                plan_sha,
            ),
            timeout,
        )
        row["commit"] = outcome(response)
        if response.get("status") != "success":
            row["succeeded"] = False
            return row, None

        kept = (
            pathlib.Path(tempfile.mkdtemp(prefix="out-", dir=scratch))
            / "out.odt"
        )
        shutil.move(str(workspace / OUTPUT_REL), str(kept))
        row["succeeded"] = True
        row["outputSha256"] = sha256_file(kept)
        return row, kept
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def run_pipeline(
    binary,
    assets,
    source,
    steps,
    source_family,
    scratch,
    validation_profile,
    timeout,
):
    """Run every step, carrying forward only successful commit outputs."""
    rows = []
    source_path = pathlib.Path(source)
    current = source_path
    for operation, version, family, document_families in steps:
        document_family = (
            source_family
            if source_family in document_families
            else document_families[0]
        )
        row, produced = run_step(
            binary,
            assets,
            current,
            operation,
            version,
            family,
            document_family,
            scratch,
            validation_profile,
            timeout,
        )
        rows.append(row)
        if produced is not None:
            if current != source_path:
                shutil.rmtree(current.parent, ignore_errors=True)
            current = produced
    return rows, current


def parse_args(argv):
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Automatic-style repair pipeline: deduplicate, converge, delete"
    )
    parser.add_argument("sources", nargs="*", metavar="SOURCE")
    parser.add_argument(
        "--repo-root",
        default=".",
        help="repository root containing the operation registry (default: .)",
    )
    parser.add_argument(
        "--print-steps",
        action="store_true",
        help="print the registry-derived step list as JSON without running a binary",
    )
    parser.add_argument("--binary", help="path to the odf-tool executable")
    parser.add_argument("--assets", help="asset path passed to odf-tool")
    parser.add_argument("--out-dir", help="directory for repaired documents")
    parser.add_argument(
        "--json", dest="json_out", help="write the JSON report here instead of stdout"
    )
    parser.add_argument("--validation-profile", default="extended-odf")
    parser.add_argument("--timeout", type=int, default=300)
    return parser.parse_args(argv)


def main(argv=None):
    """Run the command-line driver and return its documented exit status."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        steps = derive_steps(load_registry(args.repo_root))
    except PipelineRefused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2

    if args.print_steps:
        json.dump(
            [
                {
                    "operation": operation,
                    "operationVersion": version,
                    "styleFamily": family,
                    "documentFamily": displayed_document_family(document_families),
                }
                for operation, version, family, document_families in steps
            ],
            sys.stdout,
            ensure_ascii=False,
            indent=1,
        )
        sys.stdout.write("\n")
        return 0

    missing = [
        name
        for name, value in (
            ("--binary", args.binary),
            ("--assets", args.assets),
            ("--out-dir", args.out_dir),
        )
        if value is None
    ]
    if missing or not args.sources:
        print(
            "refused: running the pipeline requires --binary, --assets, "
            f"--out-dir, and at least one SOURCE (missing {missing or ['SOURCE']})",
            file=sys.stderr,
        )
        return 2

    relatives = [output_relative(source) for source in args.sources]
    if len(set(relatives)) != len(relatives):
        duplicated = sorted(
            {str(path) for path in relatives if relatives.count(path) > 1}
        )
        print(
            f"refused: output paths collide: {duplicated}; inputs with the same "
            "parent directory name and filename cannot be distinguished",
            file=sys.stderr,
        )
        return 2

    try:
        sources = [(source, source_document_family(source)) for source in args.sources]
    except PipelineRefused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2

    out_dir = pathlib.Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "steps": [
            {
                "operation": operation,
                "operationVersion": version,
                "styleFamily": family,
                "documentFamily": displayed_document_family(document_families),
            }
            for operation, version, family, document_families in steps
        ],
        "documents": [],
    }

    scratch = pathlib.Path(tempfile.mkdtemp(prefix="repair-pipeline-"))
    try:
        for source, source_family in sources:
            source_path = pathlib.Path(source)
            record = {
                "source": str(output_relative(source_path)),
                "sourceSha256": sha256_file(source_path),
            }
            rows, final = run_pipeline(
                args.binary,
                args.assets,
                source_path,
                steps,
                source_family,
                scratch,
                args.validation_profile,
                args.timeout,
            )
            record["stepRows"] = rows
            record["stepsSucceeded"] = sum(
                1 for row in rows if row.get("succeeded")
            )

            if final != source_path:
                relative = output_relative(source_path)
                destination = out_dir / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(final, destination)
                record["output"] = str(relative)
                record["outputSha256"] = sha256_file(destination)
            else:
                record["output"] = None
                record["outputSha256"] = None
            report["documents"].append(record)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    report_text = json.dumps(report, ensure_ascii=False, indent=1) + "\n"
    if args.json_out:
        pathlib.Path(args.json_out).write_text(report_text, encoding="utf-8")
    else:
        sys.stdout.write(report_text)

    def failures(field, predicate):
        found = []
        for record in report["documents"]:
            for row in record["stepRows"]:
                last = row.get("commit") or row.get("plan") or {}
                if predicate(last):
                    found.append(
                        {
                            "source": record["source"],
                            "operation": row["operation"],
                            "styleFamily": row["styleFamily"],
                            field: last[field],
                        }
                    )
        return found

    driver_errors = failures("driverError", lambda last: last.get("driverError"))
    tool_failures = failures(
        "errorCode", lambda last: last.get("errorCategory") == "tool"
    )
    for label, found in (
        ("driver errors", driver_errors),
        ("tool failures", tool_failures),
    ):
        if found:
            print(
                f"{label} in {len(found)} step(s): "
                f"{json.dumps(found[:3], ensure_ascii=False)}",
                file=sys.stderr,
            )
    return 1 if driver_errors or tool_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
