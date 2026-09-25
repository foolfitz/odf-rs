# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for the repair pipeline's derivation, guards, and state flow."""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_REL = pathlib.Path("tools/repair_pipeline.py")
REGISTRY_REL = pathlib.Path("schemas/operations/registry.json")
PIPELINE_ORDER = (
    "delete_duplicate_automatic_style_definitions",
    "converge_duplicate_automatic_styles",
    "delete_unused_automatic_styles",
)

STUB = r'''import hashlib
import json
import os
import pathlib
import sys

arguments = sys.argv[1:]
workspace = pathlib.Path(arguments[arguments.index("--workspace") + 1])
request = json.loads(sys.stdin.read())
operation = request["operations"][0]
family = operation["target"]["styleFamily"]
mode = request["options"]["mode"]
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "mode": mode,
        "operation": operation["name"],
        "styleFamily": family,
        "documentFamily": operation["target"]["documentFamily"],
        "expectedSourceSha256": request["expectedSourceSha256"],
    }) + "\n")

failure = f'{operation["name"]}|{family}'
if failure in os.environ.get("STUB_FAIL", "").split(","):
    print(json.dumps({
        "status": "blocked",
        "error": {"code": "REPAIR_METRIC_NOT_IMPROVED", "category": "operation"},
    }))
    raise SystemExit(0)
if failure in os.environ.get("STUB_TOOL_FAIL", "").split(","):
    print(json.dumps({
        "status": "error",
        "error": {"code": "TOOL_SCHEMA_ASSET_FAILURE", "category": "tool"},
    }))
    raise SystemExit(0)

metric = {"before": 1, "after": 0}
if mode == "plan":
    plan_sha = hashlib.sha256(family.encode()).hexdigest()
    print(json.dumps({
        "status": "success",
        "result": {
            "planSha256": plan_sha,
            "operations": [{"metric": metric}],
        },
    }))
    raise SystemExit(0)

source = (workspace / request["source"]).read_bytes()
output = workspace / request["output"]
output.parent.mkdir(parents=True, exist_ok=True)
output.write_bytes(
    source + b"|" + operation["name"].encode() + b"|" + family.encode()
)
print(json.dumps({
    "status": "success",
    "result": {"operations": [{"metric": metric}]},
}))
'''


def load_registry():
    with open(ROOT / REGISTRY_REL, encoding="utf-8") as handle:
        return json.load(handle)


def make_tree(registry=None, script_text=None):
    """Create a minimal isolated tree containing the registry and driver."""
    tree = pathlib.Path(tempfile.mkdtemp(prefix="pipeline-tree-"))
    (tree / REGISTRY_REL.parent).mkdir(parents=True)
    (tree / SCRIPT_REL.parent).mkdir(parents=True)
    if registry is None:
        shutil.copyfile(ROOT / REGISTRY_REL, tree / REGISTRY_REL)
    else:
        (tree / REGISTRY_REL).write_text(
            json.dumps(registry, ensure_ascii=False), encoding="utf-8"
        )
    if script_text is None:
        script_text = (ROOT / SCRIPT_REL).read_text(encoding="utf-8")
    (tree / SCRIPT_REL).write_text(script_text, encoding="utf-8")
    return tree


def load_script():
    spec = importlib.util.spec_from_file_location(
        "repair_pipeline_under_test", ROOT / SCRIPT_REL
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def print_steps(tree):
    return subprocess.run(
        [
            sys.executable,
            str(tree / SCRIPT_REL),
            "--print-steps",
            "--repo-root",
            str(tree),
        ],
        capture_output=True,
        text=True,
    )


def live_entry(registry, name):
    matches = [
        entry
        for entry in registry["repairOperations"]
        if entry.get("name") == name and entry.get("production") is True
    ]
    if len(matches) != 1:
        raise AssertionError((name, len(matches)))
    return matches[0]


class StepDerivationTests(unittest.TestCase):
    def test_steps_derive_registry_versions_families_and_document_families(self):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        process = print_steps(tree)
        self.assertEqual(process.returncode, 0, process.stderr)

        expected = []
        registry = load_registry()
        for name in PIPELINE_ORDER:
            entry = live_entry(registry, name)
            for family in entry["styleFamily"]:
                expected.append(
                    {
                        "operation": name,
                        "operationVersion": entry["operationVersion"],
                        "styleFamily": family,
                        "documentFamily": entry["documentFamily"],
                    }
                )
        self.assertEqual(json.loads(process.stdout), expected)

    def test_live_registry_currently_expands_to_sixteen_ordered_steps(self):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        process = print_steps(tree)
        self.assertEqual(process.returncode, 0, process.stderr)
        steps = json.loads(process.stdout)

        counts = {
            name: sum(step["operation"] == name for step in steps)
            for name in PIPELINE_ORDER
        }
        self.assertEqual(counts, dict(zip(PIPELINE_ORDER, (4, 6, 6))))
        self.assertEqual(
            [step["operation"] for step in steps],
            [PIPELINE_ORDER[0]] * 4
            + [PIPELINE_ORDER[1]] * 6
            + [PIPELINE_ORDER[2]] * 6,
        )

    def test_narrowing_a_registry_family_shortens_the_derived_steps(self):
        registry = load_registry()
        entry = live_entry(registry, PIPELINE_ORDER[0])
        self.assertEqual(
            entry["styleFamily"], ["table-cell", "table-row", "table-column", "table"]
        )
        entry["styleFamily"] = ["table-cell"]
        tree = make_tree(registry=registry)
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)

        process = print_steps(tree)
        self.assertEqual(process.returncode, 0, process.stderr)
        steps = json.loads(process.stdout)
        self.assertEqual(
            sum(step["operation"] == PIPELINE_ORDER[0] for step in steps), 1
        )


class GuardTests(unittest.TestCase):
    def test_outcome_keeps_the_public_error_message(self):
        response = {
            "status": "error",
            "error": {"code": "SAME_CODE", "message": "distinct cause"},
        }
        self.assertEqual(
            load_script().outcome(response)["errorMessage"], "distinct cause"
        )

    def test_new_production_repair_is_named_and_refused_before_steps_run(self):
        registry = load_registry()
        name = "fictitious_unplaced_repair"
        registry["repairOperations"].append(
            {
                "name": name,
                "operationVersion": 1,
                "production": True,
                "styleFamily": ["paragraph"],
                "documentFamily": "text",
            }
        )
        tree = make_tree(registry=registry)
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)

        process = print_steps(tree)
        self.assertEqual(process.returncode, 2, process.stdout)
        self.assertIn(name, process.stderr)
        self.assertIn("place", process.stderr)

    def test_missing_production_repair_is_named_and_refused(self):
        registry = load_registry()
        name = "rename_converted_named_styles"
        live_entry(registry, name)["production"] = False
        tree = make_tree(registry=registry)
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)

        process = print_steps(tree)
        self.assertEqual(process.returncode, 2, process.stdout)
        self.assertIn(name, process.stderr)

    def test_duplicate_live_version_is_refused(self):
        registry = load_registry()
        duplicate = dict(live_entry(registry, PIPELINE_ORDER[2]))
        duplicate["operationVersion"] = 999
        registry["repairOperations"].append(duplicate)
        tree = make_tree(registry=registry)
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)

        process = print_steps(tree)
        self.assertEqual(process.returncode, 2, process.stdout)
        self.assertIn(PIPELINE_ORDER[2], process.stderr)

    def test_invalid_registry_fields_fail_closed(self):
        module = load_script()

        cases = (
            ("operationVersion", "1", "operationVersion"),
            ("styleFamily", "paragraph", "styleFamily"),
            ("styleFamily", ["paragraph", 7], "styleFamily"),
            ("documentFamily", None, "documentFamily"),
            ("documentFamily", [], "documentFamily"),
            ("documentFamily", ["text", "text"], "documentFamily"),
        )
        for field, value, message in cases:
            with self.subTest(field=field, value=value):
                registry = load_registry()
                live_entry(registry, PIPELINE_ORDER[0])[field] = value
                with self.assertRaises(module.PipelineRefused) as caught:
                    module.derive_steps(registry)
                self.assertIn(message, str(caught.exception))

    def test_missing_required_command_arguments_are_refused(self):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        process = subprocess.run(
            [
                sys.executable,
                str(tree / SCRIPT_REL),
                "--repo-root",
                str(tree),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(process.returncode, 2, process.stdout)


class OutputPathTests(unittest.TestCase):
    def test_parent_name_distinguishes_reused_filenames(self):
        output_relative = load_script().output_relative
        self.assertEqual(str(output_relative("/data/14/I.odt")), "14/I.odt")
        self.assertEqual(str(output_relative("/data/1175/I.odt")), "1175/I.odt")
        self.assertEqual(str(output_relative("document.odt")), "document.odt")

    def test_identical_parent_and_filename_pairs_are_refused(self):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        base = pathlib.Path(tempfile.mkdtemp(prefix="pipeline-collision-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        sources = []
        for relative in ("one/same/document.odt", "two/same/document.odt"):
            source = base / relative
            source.parent.mkdir(parents=True)
            source.write_bytes(b"SOURCE")
            sources.append(source)

        process = subprocess.run(
            [
                sys.executable,
                str(tree / SCRIPT_REL),
                "--repo-root",
                str(tree),
                "--binary",
                "/bin/false",
                "--assets",
                str(tree),
                "--out-dir",
                str(base / "out"),
                *(str(source) for source in sources),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(process.returncode, 2, process.stdout)
        self.assertIn("same/document.odt", process.stderr)


class PipelineRunTests(unittest.TestCase):
    def run_with_stub(
        self, failed_steps=(), document_family="text", tool_failed_steps=()
    ):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        base = pathlib.Path(tempfile.mkdtemp(prefix="pipeline-run-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        stub = base / "stub_tool.py"
        stub.write_text(f"#!{sys.executable}\n{STUB}", encoding="utf-8")
        stub.chmod(0o755)
        suffix = {"text": ".odt", "presentation": ".odp"}[document_family]
        media_type = {
            "text": "application/vnd.oasis.opendocument.text",
            "presentation": "application/vnd.oasis.opendocument.presentation",
        }[document_family]
        source = base / f"source{suffix}"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("mimetype", media_type)
        log = base / "stub.log"
        environment = os.environ.copy()
        environment.update(
            {
                "STUB_LOG": str(log),
                "STUB_FAIL": ",".join(failed_steps),
                "STUB_TOOL_FAIL": ",".join(tool_failed_steps),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        process = subprocess.run(
            [
                sys.executable,
                str(tree / SCRIPT_REL),
                "--repo-root",
                str(tree),
                "--binary",
                str(stub),
                "--assets",
                str(tree),
                "--out-dir",
                str(base / "out"),
                str(source),
            ],
            capture_output=True,
            text=True,
            env=environment,
        )
        report = json.loads(process.stdout)
        sent = [
            json.loads(line)
            for line in log.read_text(encoding="utf-8").splitlines()
        ]
        return process, report, sent

    def assert_carry_forward_chain(self, rows):
        expected = rows[0]["inputSha256"]
        for row in rows:
            self.assertEqual(row["inputSha256"], expected, row)
            if row["succeeded"]:
                expected = row["outputSha256"]

    def test_successful_steps_chain_the_previous_commit_output(self):
        process, report, sent = self.run_with_stub()
        self.assertEqual(process.returncode, 0, process.stderr)
        rows = report["documents"][0]["stepRows"]
        self.assertEqual(len(rows), 16)
        self.assertTrue(all(row["succeeded"] for row in rows))
        self.assert_carry_forward_chain(rows)
        plans = [request for request in sent if request["mode"] == "plan"]
        self.assertEqual(
            [request["expectedSourceSha256"] for request in plans],
            [row["inputSha256"] for row in rows],
        )

    def test_failed_step_keeps_current_document_and_does_not_abort(self):
        failure = f"{PIPELINE_ORDER[1]}|text"
        process, report, _ = self.run_with_stub((failure,))
        self.assertEqual(process.returncode, 0, process.stderr)
        rows = report["documents"][0]["stepRows"]
        failed = [index for index, row in enumerate(rows) if not row["succeeded"]]
        self.assertEqual(len(failed), 1)
        index = failed[0]
        self.assertEqual(rows[index]["styleFamily"], "text")
        self.assertEqual(
            rows[index + 1]["inputSha256"], rows[index - 1]["outputSha256"]
        )
        self.assertEqual(report["documents"][0]["stepsSucceeded"], 15)
        self.assert_carry_forward_chain(rows)

    def test_tool_category_failure_is_exit_one_and_keeps_the_report(self):
        failure = f"{PIPELINE_ORDER[2]}|paragraph"
        process, report, _ = self.run_with_stub(tool_failed_steps=(failure,))
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertIn("tool failures in 1 step(s)", process.stderr)
        self.assertIn("TOOL_SCHEMA_ASSET_FAILURE", process.stderr)
        rows = report["documents"][0]["stepRows"]
        failed = [row for row in rows if not row["succeeded"]]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["plan"]["errorCategory"], "tool")
        self.assertEqual(report["documents"][0]["stepsSucceeded"], 15)

    def test_presentation_sources_use_the_widened_family_only_where_declared(self):
        process, report, sent = self.run_with_stub(document_family="presentation")
        self.assertEqual(process.returncode, 0, process.stderr)
        rows = report["documents"][0]["stepRows"]
        self.assertEqual(
            [row["documentFamily"] for row in rows],
            ["text"] * 4 + ["presentation"] * 12,
        )
        plans = [request for request in sent if request["mode"] == "plan"]
        self.assertEqual(
            [request["documentFamily"] for request in plans],
            [row["documentFamily"] for row in rows],
        )

    def test_missing_binary_is_driver_error_exit_one(self):
        tree = make_tree()
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        base = pathlib.Path(tempfile.mkdtemp(prefix="pipeline-driver-error-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        source = base / "source.odt"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")

        process = subprocess.run(
            [
                sys.executable,
                str(tree / SCRIPT_REL),
                "--repo-root",
                str(tree),
                "--binary",
                str(base / "does-not-exist"),
                "--assets",
                str(tree),
                "--out-dir",
                str(base / "out"),
                str(source),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(process.returncode, 1, process.stdout[:400])
        self.assertIn("driver errors", process.stderr)
        report = json.loads(process.stdout)
        rows = report["documents"][0]["stepRows"]
        self.assertEqual(report["documents"][0]["stepsSucceeded"], 0)
        self.assertTrue(all(not row["succeeded"] for row in rows))


if __name__ == "__main__":
    unittest.main()
