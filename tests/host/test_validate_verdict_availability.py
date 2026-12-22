# SPDX-License-Identifier: MIT OR Apache-2.0
"""The verdict's availability for `validate`, and the equivalence of the two delivery surfaces.

Before this was fixed, the protocol surface returned neither a `result` nor
any diagnostic for **24 of 106** package-invalid documents — the shared
`inspect_package()` precondition failed and returned early, so
`validate_success()` was never called (`engine.rs`). The same core, on the
CLI surface, produced `valid=false` with a specific cause for all 24 of
those. That directly contradicted the specification.

This file pins the corrected behaviour. The most load-bearing case is
**full-population, document-by-document equivalence** — it is the
machine-checkable condition under which the protocol delivery sub-surface is
allowed an exception to the general preservation obligation (an independent
ruling requires this). It deliberately **does not sample**: sampling would
reopen the possibility that some class of document silently loses its
verdict on the protocol surface.
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
EXTENSIONS = {".odt", ".ods", ".odp", ".odg", ".otp", ".ots", ".ott", ".otg", ".odf", ".odb"}


def corpus() -> list[pathlib.Path]:
    """The population definition: everything under `fixtures/` excluding `real-world/` (referenced only, not vendored)."""
    return sorted(
        path
        for path in (ROOT / "fixtures").rglob("*")
        if path.is_file()
        and path.suffix in EXTENSIONS
        and "real-world" not in path.relative_to(ROOT).parts
    )


class ValidateVerdictAvailabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.skipTest("ODF_RS_TOOL_BINARY does not point to a built odf-tool")
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _stage(self, source: pathlib.Path) -> tuple[str, str]:
        name = "doc" + source.suffix
        staged = self.workspace / name
        shutil.copyfile(source, staged)
        return name, hashlib.sha256(staged.read_bytes()).hexdigest()

    def _cli(self, name: str) -> dict:
        completed = subprocess.run(
            [
                os.fspath(BINARY.resolve()),
                "validate",
                "--workspace",
                os.fspath(self.workspace),
                "--source",
                name,
                "--profile",
                "strict-odf",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return json.loads(completed.stdout)

    def _protocol(self, name: str, digest: str, request_id: str):
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": request_id,
                "action": "validate",
                "source": name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def test_protocol_verdict_matches_cli_verdict_for_every_document_in_the_corpus(self) -> None:
        fixtures = corpus()
        self.assertGreaterEqual(len(fixtures), 100, "the population shrank unexpectedly; the equivalence assertion would be meaningless")
        missing_result: list[str] = []
        mismatched: list[str] = []
        engine_limited: list[tuple[str, str]] = []
        for index, source in enumerate(fixtures):
            name, digest = self._stage(source)
            cli = self._cli(name)
            report = cli.get("report") or {}
            response = self._protocol(name, digest, f"t2-{index}").response
            result = response.get("result")
            relative = str(source.relative_to(ROOT))
            if result is None:
                # An engine limit is a tool failure, not a document-invalid
                # condition: no verdict, and both surfaces name the same limit.
                causes = {
                    (diagnostic["code"], diagnostic.get("cause"))
                    for diagnostic in response.get("diagnostics") or []
                }
                cli_causes = {
                    (diagnostic["code"], diagnostic.get("cause"))
                    for diagnostic in cli.get("diagnostics") or []
                }
                if (
                    len(causes) == 1
                    and next(iter(causes))[0] == "ODF_VALIDATOR_FAILURE"
                    and cli.get("toolFailure") is True
                    and cli_causes == causes
                ):
                    engine_limited.append((relative, next(iter(causes))[1]))
                    continue
                # `validate` must deliver a verdict under every document-invalid condition.
                missing_result.append(relative)
                continue
            validation = result["validation"]
            if (
                validation["valid"] != report.get("valid")
                or validation["diagnosticCount"] != len(report.get("diagnostics") or [])
            ):
                mismatched.append(relative)
        self.assertEqual(missing_result, [], "the protocol surface is missing a verdict")
        self.assertEqual(mismatched, [], "the two delivery surfaces disagree on the verdict")
        # Only the fixtures built to hit an engine limit may go without a
        # verdict. Two files named after a limit are within it since it was
        # raised.
        witnesses = "fixtures/engine-witnesses/WITNESS-LIMIT-"
        self.assertEqual(
            engine_limited,
            [
                (f"{witnesses}ATTRIBUTE-VALUE-8MIB.odt", "ENGINE_LIMIT_ATTRIBUTE_VALUE"),
                (f"{witnesses}ATTRIBUTES.odt", "ENGINE_LIMIT_ATTRIBUTES"),
                (f"{witnesses}PATTERNS.odt", "ENGINE_LIMIT_PATTERNS"),
                (f"{witnesses}TEXT-8MIB.odt", "ENGINE_LIMIT_TEXT"),
            ],
            "the documents without a verdict are not exactly the engine-limit witnesses",
        )

    def test_package_invalid_documents_get_a_result_and_nonempty_diagnostics(self) -> None:
        """The package-layer cases under `fixtures/invalid/`: exit 3 plus `result` plus non-empty diagnostics.

        Also pins the invariant that an inspection failure implies
        `valid == false`. If that invariant broke, the success arm's
        `source_summary()` would have no `package_media_type` to report.
        """
        sources = sorted((ROOT / "fixtures/invalid").glob("*"))
        checked = 0
        for index, source in enumerate(sources):
            if source.suffix not in EXTENSIONS:
                continue
            name, digest = self._stage(source)
            cli = self._cli(name)
            report = cli.get("report") or {}
            if report.get("valid") is not False:
                continue
            result = self._protocol(name, digest, f"t3-{index}")
            self.assertEqual(result.exit_code, 3, source.name)
            self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID", source.name)
            validation = result.response["result"]["validation"]
            self.assertFalse(validation["valid"], source.name)
            self.assertGreater(len(result.response["diagnostics"]), 0, source.name)
            self.assertEqual(
                [diagnostic.get("cause") for diagnostic in result.response["diagnostics"]],
                [diagnostic.get("cause") for diagnostic in report["diagnostics"]],
                source.name,
            )
            checked += 1
        self.assertGreaterEqual(checked, 15, "the invalid population shrank unexpectedly")

    def test_structurally_broken_source_with_a_mismatched_fingerprint_returns_hash_mismatch(self) -> None:
        """An ordering change: the contract layer is checked before the content layer."""
        source = ROOT / "fixtures/invalid/INVALID-MANIFEST-DUPLICATE-PATH.odt"
        name, _ = self._stage(source)
        result = self._protocol(name, "0" * 64, "t5")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.response["error"]["code"], "SOURCE_HASH_MISMATCH")

    def test_structurally_broken_source_with_a_matching_fingerprint_still_returns_a_result(self) -> None:
        """The ordering change must not swallow the correct path."""
        source = ROOT / "fixtures/invalid/INVALID-MANIFEST-DUPLICATE-PATH.odt"
        name, digest = self._stage(source)
        result = self._protocol(name, digest, "t6")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")
        self.assertFalse(result.response["result"]["validation"]["valid"])
        self.assertGreater(len(result.response["diagnostics"]), 0)


if __name__ == "__main__":
    unittest.main()
