import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import threading
import time
import unittest

from odf_rs_host import ProtocolError, RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
FAKE = ROOT / "tests/host/fake_tool.py"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PythonHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-host-test-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        shutil.copyfile(
            ROOT / "fixtures/validation/corpus/VALIDATION-ODT-1.4.odt",
            self.workspace / "sample.odt",
        )
        self.config = ToolConfig.create(
            FAKE.resolve(), self.workspace, ROOT.resolve(), timeout_seconds=1.0
        )
        self.host = RustToolHost(self.config)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(self, scenario: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": scenario,
            "action": "inspect",
            "source": "sample.odt",
            "expectedSourceSha256": sha256(self.workspace / "sample.odt"),
            "options": {},
        }

    def assert_protocol_error(self, scenario: str, code: str) -> None:
        with self.assertRaises(ProtocolError) as caught:
            self.host.invoke(self.request(scenario))
        self.assertEqual(caught.exception.code, code)

    def test_valid_fake_contract(self) -> None:
        result = self.host.invoke(self.request("fake-ok"))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.response["status"], "success")

    def test_response_smuggling_and_mismatch_matrix(self) -> None:
        cases = {
            "fake-wrong-id": "HOST_REQUEST_ID_MISMATCH",
            "fake-wrong-version": "HOST_RESPONSE_SCHEMA_INVALID",
            "fake-unknown-field": "HOST_RESPONSE_SCHEMA_INVALID",
            "fake-wrong-provenance": "HOST_PROVENANCE_MISMATCH",
            "fake-wrong-source": "HOST_SOURCE_FINGERPRINT_MISMATCH",
            "fake-no-provenance": "HOST_RESPONSE_SCHEMA_INVALID",
            "fake-invalid-utf8": "HOST_STDOUT_JSON_INVALID",
            "fake-malformed": "HOST_STDOUT_JSON_INVALID",
            "fake-prefix": "HOST_STDOUT_JSON_INVALID",
            "fake-two": "HOST_STDOUT_FRAMING_INVALID",
            "fake-wrong-exit": "HOST_EXIT_STATUS_MISMATCH",
            "fake-stdout-limit": "HOST_STDOUT_LIMIT",
            "fake-stderr-limit": "HOST_STDERR_LIMIT",
        }
        for scenario, code in cases.items():
            with self.subTest(scenario=scenario):
                self.assert_protocol_error(scenario, code)

    def test_environment_allowlist(self) -> None:
        result = self.host.invoke(self.request("fake-env"))
        observed = json.loads(result.stderr_bytes)
        self.assertEqual(
            observed,
            {"HOME": False, "PATH": False, "PYTHONPATH": False, "HTTP_PROXY": False, "HTTPS_PROXY": False},
        )

    def test_timeout_kills_process_group(self) -> None:
        host = RustToolHost(
            ToolConfig.create(
                FAKE.resolve(), self.workspace, ROOT.resolve(), timeout_seconds=3.0
            )
        )
        with self.assertRaises(ProtocolError) as caught:
            host.invoke(self.request("fake-child-hang"))
        self.assertEqual(caught.exception.code, "HOST_TIMEOUT")
        pid_file = self.workspace / "fake-child-hang.pid"
        self.assertTrue(pid_file.is_file(), "fake child did not complete the handshake before the timeout")
        pid = int(pid_file.read_text())
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            self.fail("child process remained after process-group timeout")

    def test_cancel_kills_process(self) -> None:
        cancel = threading.Event()
        timer = threading.Timer(0.1, cancel.set)
        timer.start()
        try:
            with self.assertRaises(ProtocolError) as caught:
                self.host.invoke(self.request("fake-cancel"), cancel=cancel)
            self.assertEqual(caught.exception.code, "HOST_CANCELLED")
        finally:
            timer.cancel()

    def test_path_and_executable_config_are_double_checked(self) -> None:
        invalid = self.request("fake-ok")
        invalid["source"] = "../sample.odt"
        with self.assertRaises(ProtocolError):
            self.host.invoke(invalid)
        with self.assertRaises(ProtocolError) as caught:
            ToolConfig.create(pathlib.Path("fake_tool.py"), self.workspace, ROOT.resolve())
        self.assertEqual(caught.exception.code, "HOST_EXECUTABLE_INVALID")

    def test_executable_hash_is_rechecked_before_invocation(self) -> None:
        copied = self.workspace / "fake-copy.py"
        shutil.copyfile(FAKE, copied)
        copied.chmod(0o755)
        config = ToolConfig.create(
            copied, self.workspace, ROOT.resolve(), timeout_seconds=1.0
        )
        host = RustToolHost(config)
        copied.write_bytes(copied.read_bytes() + b"\n# changed\n")
        with self.assertRaises(ProtocolError) as caught:
            host.invoke(self.request("fake-ok"))
        self.assertEqual(caught.exception.code, "HOST_EXECUTABLE_HASH_MISMATCH")

    def test_commit_output_must_exist_and_match(self) -> None:
        request = {
            "protocolVersion": 1,
            "requestId": "fake-output-missing",
            "action": "apply",
            "source": "sample.odt",
            "expectedSourceSha256": sha256(self.workspace / "sample.odt"),
            "output": "result.odt",
            "operations": [
                {
                    "name": "experimental_replace_text",
                    "operationVersion": 0,
                    "target": "bookmark:p2-target",
                    "arguments": {"replacementText": "x"},
                    "preconditions": {
                        "currentTextSha256": "0" * 64,
                        "expectedMatches": 1,
                    },
                }
            ],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": "commit",
            },
            "expectedPlanSha256": "0" * 64,
        }
        with self.assertRaises(ProtocolError) as caught:
            self.host.invoke(request)
        self.assertEqual(caught.exception.code, "HOST_OUTPUT_ARTIFACT_INVALID")


if __name__ == "__main__":
    unittest.main()
