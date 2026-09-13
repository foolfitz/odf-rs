# SPDX-License-Identifier: MIT OR Apache-2.0
"""Acceptance gate for `converge_duplicate_automatic_styles`.

Built entirely on self-produced fixtures, so it runs to completion without
any corpus.

Load-bearing cases:

- `test_converges_to_canonical_without_losing_any_definitions`: convergence
  **does not delete definitions**, so the document does not shrink; shrinking
  it is a separate, later step.
- `test_a_reference_invisible_to_the_projection_makes_the_operation_fail_closed`.
- `test_a_cross_family_name_collision_makes_the_operation_fail_closed`.

**The discriminating power of a precondition failure now moves through
`error.message` instead of `diagnostics[].cause`**: the collapse arm no
longer attaches a validation diagnostic (`ODF_PACKAGE_INVALID`/`package` is
false for this arm — reaching the operation stage at all already proves the
package gate passed in full). **The narrowing of the machine-readable
channel is an explicitly accepted loss**: code must not branch on `message`,
so the precise scope of what is lost is **telling specific preconditions
apart programmatically**, not knowing which one it is. The two tests below
therefore now assert the static per-cause messages, and pin the property
that **messages for the same code but different reasons must differ**.
- `test_only_converging_then_deleting_actually_shrinks_the_document`: the
  two-step pipeline (depends on the `text`/`paragraph` family support in
  `delete_unused_automatic_styles`).
"""
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig
from odf_rs_lab.protocol import ProtocolError

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"

CONVERGE = "P7-REPAIR-CONVERGE.odt"
INVISIBLE = "P7-REPAIR-INVISIBLE-REF.odt"
COLLISION = "P7-REPAIR-FAMILY-COLLISION.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())


def production_version(name: str) -> int:
    """Read the operation's production version from the registry.

    **Must not be hardcoded.** A hardcoded version would not turn red on the
    next bump — it would instead get blocked by the protocol's version gate
    as `PROTOCOL_INVALID_REQUEST`, silently turning these tests into tests
    of "an old version gets rejected" while none of what they **claim** to
    test would actually run. This actually happened once, taking down 9
    host tests at the same time.
    """
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, f"{name} must have exactly one production version: {versions}"
    return versions[0]


CONVERGE_VERSION = production_version("converge_duplicate_automatic_styles")
DELETE_VERSION = production_version("delete_unused_automatic_styles")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ConvergeDuplicateStylesTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-converge-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, fixture: str, name: str = "doc.odt") -> str:
        shutil.copyfile(FIXTURES / fixture, self.workspace / name)
        return sha256((self.workspace / name).read_bytes())

    def request(
        self,
        source_sha256: str,
        mode: str,
        operation: str = "converge_duplicate_automatic_styles",
        operation_version: int = CONVERGE_VERSION,
        style_family: str = "paragraph",
        source: str = "doc.odt",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"converge-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": output,
            "operations": [
                {
                    "name": operation,
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": style_family,
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            value["expectedPlanSha256"] = plan_sha256
        return value

    def commit(self, fixture: str, **kwargs):
        source_sha256 = self.stage(fixture, kwargs.get("source", "doc.odt"))
        plan = self.host.invoke(self.request(source_sha256, "plan", **kwargs))
        self.assertEqual(plan.exit_code, 0, plan.response)
        return plan, self.host.invoke(
            self.request(
                source_sha256,
                "commit",
                plan_sha256=plan.response["result"]["planSha256"],
                **kwargs,
            )
        )

    def content_of(self, relative: str) -> str:
        with zipfile.ZipFile(self.workspace / relative) as archive:
            return archive.read("content.xml").decode()

    def test_converges_to_canonical_without_losing_any_definitions(self) -> None:
        plan, commit = self.commit(CONVERGE)
        operation = plan.response["result"]["operations"][0]
        self.assertEqual(
            operation["metric"]["name"], "nonCanonicalDuplicateStyleReferences"
        )
        # CONV-B has one user, CONV-C has two -> 3 references pointing at a
        # non-canonical style in total.
        self.assertEqual(operation["metric"]["before"], 3)
        self.assertEqual(operation["metric"]["after"], 0)

        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])
        content = self.content_of("output/fixed.odt")
        self.assertEqual(content.count('text:style-name="CONV-A"'), 4)
        self.assertNotIn('text:style-name="CONV-B"', content)
        self.assertNotIn('text:style-name="CONV-C"', content)
        for name in ("CONV-A", "CONV-B", "CONV-C"):
            self.assertIn(
                f'style:name="{name}"', content, "convergence must not delete any definition"
            )

    def test_a_reference_invisible_to_the_projection_makes_the_operation_fail_closed(self) -> None:
        source_sha256 = self.stage(INVISIBLE)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        # Discriminating power now comes from the static per-cause message.
        self.assertEqual(
            plan.response["error"]["message"],
            "The source uses an automatic style name in an attribute"
            " the repair cannot verify",
        )
        # This arm must not attach a spurious diagnostic.
        self.assertEqual(plan.response.get("diagnostics", []), [])

    def test_a_cross_family_name_collision_makes_the_operation_fail_closed(self) -> None:
        source_sha256 = self.stage(COLLISION)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        self.assertEqual(
            plan.response["error"]["message"],
            "The source reuses one automatic style name across style families",
        )
        self.assertEqual(plan.response.get("diagnostics", []), [])

    def test_messages_for_the_same_code_but_different_reasons_must_differ(self) -> None:
        """`REPAIR_PRECONDITION_UNSUPPORTED` is a shared code, and all its
        discriminating power is in `message` — two reasons giving the same
        sentence says nothing at all."""
        messages = set()
        for fixture in (INVISIBLE, COLLISION):
            source_sha256 = self.stage(fixture)
            plan = self.host.invoke(self.request(source_sha256, "plan"))
            self.assertEqual(
                plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
            )
            messages.add(plan.response["error"]["message"])
        self.assertEqual(len(messages), 2, f"messages were not distinguished: {messages}")

    def test_only_converging_then_deleting_actually_shrinks_the_document(self) -> None:
        """Convergence by itself does not shrink the document; only chaining delete afterward does."""
        original = (FIXTURES / CONVERGE).stat().st_size
        _, commit = self.commit(CONVERGE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        converged_bytes = commit.response["result"]["output"]["bytes"]

        shutil.copyfile(self.workspace / "output/fixed.odt", self.workspace / "step2.odt")
        step2_sha256 = sha256((self.workspace / "step2.odt").read_bytes())
        delete_kwargs = {
            "operation": "delete_unused_automatic_styles",
            "operation_version": DELETE_VERSION,
            "source": "step2.odt",
            "output": "output/final.odt",
        }
        plan = self.host.invoke(self.request(step2_sha256, "plan", **delete_kwargs))
        self.assertEqual(plan.exit_code, 0, plan.response)
        # Convergence produces two orphans (CONV-B/CONV-C).
        self.assertEqual(plan.response["result"]["operations"][0]["metric"]["before"], 2)
        final = self.host.invoke(
            self.request(
                step2_sha256,
                "commit",
                plan_sha256=plan.response["result"]["planSha256"],
                **delete_kwargs,
            )
        )
        self.assertEqual(final.exit_code, 0, final.response)
        final_bytes = final.response["result"]["output"]["bytes"]
        self.assertLess(final_bytes, converged_bytes, "only shrinks after the second step")
        self.assertLess(final_bytes, original)
        content = self.content_of("output/final.odt")
        self.assertIn('style:name="CONV-A"', content)
        self.assertNotIn('style:name="CONV-B"', content)
        self.assertNotIn('style:name="CONV-C"', content)

    def test_families_outside_the_fence_are_rejected(self) -> None:
        # `table-cell` has been inside the fence since v12; witnesses for
        # outside the fence are now `table-row` (projected but not accepted)
        # and `graphic`.
        source_sha256 = self.stage(CONVERGE)
        for family in ("table-row", "graphic"):
            with self.subTest(family=family):
                with self.assertRaises(ProtocolError):
                    self.host.invoke(
                        self.request(source_sha256, "plan", style_family=family)
                    )

    def test_apply_does_not_accept_repair_operations(self) -> None:
        """converge belongs to the repair vocabulary; `apply` must not accept it."""
        source_sha256 = self.stage(CONVERGE)
        request = self.request(source_sha256, "plan")
        request["action"] = "apply"
        with self.assertRaises(ProtocolError):
            self.host.invoke(request)

    def test_registry_and_capabilities_list_converge(self) -> None:
        registry = REGISTRY
        names = {
            entry["name"]
            for entry in registry["repairOperations"]
            if entry.get("production")
        }
        self.assertIn("converge_duplicate_automatic_styles", names)
        for section in ("productionOperations", "supersededOperations", "testOperations"):
            others = {entry["name"] for entry in registry[section]}
            self.assertNotIn("converge_duplicate_automatic_styles", others)

        digest = self.stage(CONVERGE)
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "cap",
                "action": "inspect",
                "source": "doc.odt",
                "expectedSourceSha256": digest,
                "options": {},
            }
        )
        self.assertEqual(result.exit_code, 0, result.response)
        repairs = {
            item["name"]
            for item in result.response["result"]["capabilities"]["repairOperations"]
        }
        self.assertIn("converge_duplicate_automatic_styles", repairs)

    def test_every_superseded_version_is_rejected(self) -> None:
        """After a version bump, **every** superseded version is rejected by the protocol.

        Matches the treatment of `delete_unused_automatic_styles` v1. The
        quantifier comes from the registry's actual contents, not a
        hardcoded version number.
        """
        digest = self.stage(CONVERGE)
        superseded = [
            entry["operationVersion"]
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "converge_duplicate_automatic_styles"
            and not entry.get("production")
        ]
        self.assertTrue(superseded, "there must be at least one superseded version")
        for version in superseded:
            with self.subTest(version=version), self.assertRaises(ProtocolError):
                self.host.invoke(
                    self.request(digest, "plan", operation_version=version)
                )

    def test_registry_records_both_the_production_version_and_every_superseded_version(self) -> None:
        entries = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "converge_duplicate_automatic_styles"
        ]
        versions = {entry["operationVersion"]: entry for entry in entries}
        current = CONVERGE_VERSION
        # Version numbers are consecutive, with no gaps.
        self.assertEqual(set(versions), set(range(1, current + 1)))
        self.assertTrue(versions[current]["production"])
        for version in range(1, current):
            self.assertFalse(versions[version]["production"], version)
            self.assertEqual(versions[version]["supersededBy"], version + 1, version)
            # The metric name is unchanged -- once an old version is
            # rejected outright, there is no ambiguity from two meanings
            # coexisting.
            self.assertEqual(
                versions[version]["metricName"], versions[current]["metricName"]
            )
        # A name in repairOperations must not appear in any of the other three sections.
        for section in ("productionOperations", "supersededOperations", "testOperations"):
            names = {entry["name"] for entry in REGISTRY[section]}
            self.assertNotIn("converge_duplicate_automatic_styles", names)


if __name__ == "__main__":
    unittest.main()
