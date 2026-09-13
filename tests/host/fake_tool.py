#!/usr/bin/python3
"""Host fault-injection double for tests; must never be used as the production tool."""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def main() -> int:
    arguments = sys.argv[1:]
    workspace = pathlib.Path(arguments[arguments.index("--workspace") + 1])
    assets = pathlib.Path(arguments[arguments.index("--assets") + 1])
    raw = sys.stdin.buffer.read()
    request = json.loads(raw)
    scenario = request["requestId"]

    if scenario in ("fake-hang", "fake-cancel"):
        time.sleep(120)
    if scenario in ("fake-child-hang", "fake-cancel-child"):
        child = subprocess.Popen(["/usr/bin/python3", "-c", "import time; time.sleep(120)"])
        (workspace / f"{scenario}.pid").write_text(str(child.pid))
        time.sleep(120)
    if scenario == "fake-invalid-utf8":
        sys.stdout.buffer.write(b"\xff\n")
        return 0
    if scenario == "fake-malformed":
        sys.stdout.write("{bad\n")
        return 0
    if scenario == "fake-prefix":
        sys.stdout.write("log:")
    if scenario == "fake-stdout-limit":
        sys.stdout.buffer.write(b"x" * (4 * 1024 * 1024 + 1))
        return 0
    if scenario == "fake-stderr-limit":
        sys.stderr.buffer.write(b"x" * (16 * 1024 * 1024 + 1))
        sys.stderr.flush()

    request_schema = (assets / "schemas/protocol/v1/request.schema.json").read_bytes()
    response_schema = (assets / "schemas/protocol/v1/response.schema.json").read_bytes()
    registry = (assets / "schemas/operations/registry.json").read_bytes()
    schema_lock = (assets / "schemas/schema-lock.json").read_bytes()
    source = workspace / request["source"]
    source_bytes = source.read_bytes()
    provenance = {
        "protocolSchemaSha256": sha256(request_schema + b"\0" + response_schema),
        "operationRegistrySha256": sha256(registry),
        "schemaLockSha256": sha256(schema_lock),
    }
    response = {
        "protocolVersion": 1,
        "requestId": scenario,
        "status": "success",
        "action": request["action"],
        "tool": {
            "name": "odf-tool",
            "version": "0.1.0-fake",
            "sourceRevision": "fake-fixed",
            "buildTarget": "x86_64-unknown-linux-gnu",
        },
        "source": {
            "path": request["source"],
            "bytes": len(source_bytes),
            "sha256": sha256(source_bytes),
            "mediaType": "application/vnd.oasis.opendocument.text",
            "odfVersion": "1.4",
        },
        "result": {
            "kind": "inspect",
            # Each of the three read-only kinds has its own read-contract
            # channel, whose version stamp is a required const. The fake
            # tool sends it too, or it could not produce a schema-valid
            # response.
            "readContractVersion": 2,
            "entryCount": 1,
            "declaredUncompressedBytes": 1,
            "actualUncompressedBytes": 1,
            "capabilities": {
                "actions": ["inspect", "project", "validate", "apply", "repair"],
                "repairOperations": [],
                "operations": [],
                "odfVersions": ["1.1", "1.2", "1.3", "1.4"],
                "validationProfiles": ["strict-odf", "preservation-lab", "extended-odf"],
                "resourceProfile": "experimental-default-v1",
                "readContracts": {"inspect": 2, "project": 3, "validate": 2},
            },
        },
        "diagnostics": [],
        "provenance": provenance,
    }

    if scenario in ("fake-output-missing", "fake-output-wrong-hash"):
        operation = request["operations"][0]
        response["result"] = {
            "kind": "apply",
            "mode": "commit",
            "planSha256": request["expectedPlanSha256"],
            "wouldPublish": True,
            "operations": [
                {
                    "index": 0,
                    "name": operation["name"],
                    "operationVersion": operation["operationVersion"],
                    "status": "applied",
                    "normalizedOperation": operation,
                    "matchedTarget": operation["target"],
                    "matchCount": 1,
                    "changedCount": 1,
                    "changedPart": "content.xml",
                    "currentValueSha256": "0" * 64,
                    "replacementValueSha256": "1" * 64,
                    "targetPostcondition": True,
                    "preservationPostcondition": True,
                    "postcondition": "passed",
                }
            ],
            "output": {
                "path": request["output"],
                "bytes": 0,
                "sha256": "0" * 64,
                "mediaType": "application/vnd.oasis.opendocument.text",
                "validation": {
                    "valid": True,
                    "toolFailure": False,
                    "profile": "strict-odf",
                    "schemaValid": True,
                    "preservationAssertionsPassed": None,
                    "diagnosticCount": 0,
                    # Always present; zero-valued outside the extended profile.
                    "filteredForeign": {
                        "elements": 0,
                        "attributes": 0,
                        "namespaces": [],
                    },
                    "validatedParts": [],
                },
            },
        }
        if scenario == "fake-output-wrong-hash":
            (workspace / request["output"]).write_bytes(b"actual-output")

    if scenario == "fake-wrong-id":
        response["requestId"] = "wrong"
    elif scenario == "fake-wrong-version":
        response["protocolVersion"] = 2
    elif scenario == "fake-unknown-field":
        response["unknown"] = True
    elif scenario == "fake-wrong-provenance":
        response["provenance"]["protocolSchemaSha256"] = "0" * 64
    elif scenario == "fake-wrong-source":
        response["source"]["sha256"] = "0" * 64
    elif scenario == "fake-no-provenance":
        del response["provenance"]
    elif scenario == "fake-env":
        forbidden = ["HOME", "PATH", "PYTHONPATH", "HTTP_PROXY", "HTTPS_PROXY"]
        sys.stderr.write(json.dumps({name: name in os.environ for name in forbidden}))

    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
    sys.stdout.write(encoded)
    if scenario == "fake-two":
        sys.stdout.write(encoded)
    if scenario == "fake-wrong-exit":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
