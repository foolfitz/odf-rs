import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_host import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(
    os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool")
)
SOURCE = ROOT / "fixtures/preservation/PRESERVATION-ODT.odt"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RealToolProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the pinned binary with the protocol-test-operation feature first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-real-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        shutil.copyfile(SOURCE, self.workspace / "PRESERVATION-ODT.odt")
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )
        self.source_sha256 = sha256(self.workspace / "PRESERVATION-ODT.odt")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(self, request_id: str, action: str, options: dict) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": request_id,
            "action": action,
            "source": "PRESERVATION-ODT.odt",
            "expectedSourceSha256": self.source_sha256,
            "options": options,
        }

    def apply(self, mode: str, plan_sha256: str | None = None) -> dict:
        request = self.request(
            f"real-{mode}",
            "apply",
            {"validationProfile": "strict-odf", "odfVersion": "1.4", "mode": mode},
        )
        request["output"] = "output/result.odt"
        request["operations"] = [
            {
                "name": "experimental_replace_text",
                "operationVersion": 0,
                "target": "bookmark:p2-target",
                "arguments": {"replacementText": "Phase 4 已修改"},
                "preconditions": {
                    "currentTextSha256": "c9db755bbe7cf30b53728173126e56ad64f32998da99fbae5956385dfedfa0da",
                    "expectedMatches": 1,
                },
            }
        ]
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def test_inspect_validate_plan_commit_real_flow(self) -> None:
        inspect = self.host.invoke(self.request("real-inspect", "inspect", {}))
        self.assertEqual(inspect.response["result"]["kind"], "inspect")

        validate = self.host.invoke(
            self.request(
                "real-validate",
                "validate",
                {"validationProfile": "strict-odf", "odfVersion": "1.4"},
            )
        )
        self.assertTrue(validate.response["result"]["validation"]["valid"])

        plan = self.host.invoke(self.apply("plan"))
        self.assertFalse((self.workspace / "output/result.odt").exists())
        plan_sha256 = plan.response["result"]["planSha256"]

        commit = self.host.invoke(self.apply("commit", plan_sha256))
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertTrue((self.workspace / "output/result.odt").is_file())
        self.assertEqual(sha256(self.workspace / "PRESERVATION-ODT.odt"), self.source_sha256)


if __name__ == "__main__":
    unittest.main()
