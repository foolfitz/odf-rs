# SPDX-License-Identifier: MIT OR Apache-2.0
"""The read-contract version stamp for the read-only kinds, observed from the caller's side.

The cargo tests covering this compare two schema declarations against a build
constant; they never observe what the engine actually sends. At one point,
`"kind": "validate"` had **three** send sites but only two of them were
updated when the read-contract stamp was introduced, so `apply`'s rejection
response for a non-conformant source was missing the required
`readContractVersion` — 431 cargo tests, 177 host tests, and the protocol
verifier all stayed green, because **no test drove `action: apply` against a
non-conformant source**.

This file fills exactly that gap, and fills it from the consumer's side:
`RustToolHost.invoke()` validates the tool's response against the response
schema, so a missing field raises `HOST_RESPONSE_SCHEMA_INVALID` right there.
Before the fix landed, this file's regression test for that gap raised that
error directly.

The `readContracts` advertisement is also compared here — if the
advertisement and the response disagree, the caller ends up with a channel
where "the advertisement says 1, the response says something else," which
defeats the whole point of having a version stamp.
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
EXTENDED = ROOT / "fixtures/extended-conformance"
STYLE_CORPUS = ROOT / "fixtures/styles/corpus"

# A source that is non-conformant under `strict-odf` — `apply` must reject
# it during precondition validation.
NON_CONFORMING = "EXTENDED-FOREIGN.odt"
CONFORMING = "STYLES-ODT-STYLE-CHAIN.odt"


class ReadContractTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-readcontract-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, source: pathlib.Path) -> str:
        shutil.copyfile(source, self.workspace / source.name)
        return hashlib.sha256((self.workspace / source.name).read_bytes()).hexdigest()

    def advertised(self, fixture: str, source_sha256: str) -> dict:
        """The capability advertisement only appears in `inspect`'s response — there is no separate capabilities action."""
        response = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "rc-caps",
                "action": "inspect",
                "source": fixture,
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        ).response
        return response["result"]["capabilities"]["readContracts"]

    def apply_request(self, fixture: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "rc-apply",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [
                {
                    "name": "create_paragraph_style",
                    "operationVersion": 3,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "style-catalog",
                        "anchor": "ReadContractProbe",
                    },
                    "arguments": {
                        "styleProperties": [
                            {
                                "propertyKey": "style:text-properties/fo:color",
                                "propertyValue": "#0070c0",
                            }
                        ]
                    },
                    "preconditions": {"expectedAbsent": True},
                }
            ],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": "plan",
            },
        }

    def test_apply_rejection_of_a_nonconforming_source_carries_a_version_stamp(self) -> None:
        """Regression test for the gap described above. This path previously had no test coverage at all."""
        source_sha256 = self.stage(EXTENDED / NON_CONFORMING)
        # invoke() itself validates the tool's response against the response
        # schema; a missing field raises here.
        result = self.host.invoke(self.apply_request(NON_CONFORMING, source_sha256))
        self.assertEqual(result.response["status"], "error")
        self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")
        attached = result.response["result"]
        self.assertEqual(attached["kind"], "validate")
        self.assertEqual(
            attached["readContractVersion"],
            self.advertised(NON_CONFORMING, source_sha256)["validate"],
            "the read-contract stamp on the validation report attached to an apply rejection disagrees with the capability advertisement",
        )

    def test_each_read_only_action_sends_a_version_stamp_matching_the_advertisement(self) -> None:
        source_sha256 = self.stage(STYLE_CORPUS / CONFORMING)
        advertised = self.advertised(CONFORMING, source_sha256)
        self.assertEqual(sorted(advertised), ["inspect", "project", "tables", "validate"])
        for action in ("inspect", "project", "validate", "tables"):
            with self.subTest(action=action):
                request = {
                    "protocolVersion": 1,
                    "requestId": f"rc-{action}",
                    "action": action,
                    "source": CONFORMING,
                    "expectedSourceSha256": source_sha256,
                }
                request["options"] = (
                    {"validationProfile": "strict-odf", "odfVersion": "1.4"}
                    if action == "validate"
                    else {}
                )
                response = self.host.invoke(request).response
                self.assertEqual(response["status"], "success", response)
                self.assertEqual(
                    response["result"]["readContractVersion"],
                    advertised[action],
                    f"{action}: the response's read-contract stamp disagrees with the capability advertisement",
                )


if __name__ == "__main__":
    unittest.main()
