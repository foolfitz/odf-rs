"""A Python host for a pinned binary, bounded stdio, and strict JSON responses."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import selectors
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any

from .schema import SchemaViolation, StrictSchema


REQUEST_LIMIT = 1024 * 1024
STDOUT_LIMIT = 4 * 1024 * 1024
STDERR_LIMIT = 16 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 75.0
# Widening the header classification (`DEFLATE_LEVEL_HINT_NORMALIZATION`)
# expanded the acceptance surface, bumping each of the six `apply`-side
# production operations by one version; older versions moved into the
# registry's `supersededOperations`, and the host must no longer accept them.
# Routing version detection through odfvalidator turned a class of sources
# previously rejected with `SOURCE_DOCUMENT_INVALID` into accepted ones ⇒
# another acceptance-surface expansion, bumping each of the six by one more
# version; older versions likewise moved into `supersededOperations`.
PRODUCTION_OPERATION_ASSETS = {
    ("replace_text_block", 3): "schemas/operations/replace_text_block-v3.schema.json",
    ("set_cell_range_values", 3): "schemas/operations/set_cell_range_values-v3.schema.json",
    # The ODP contract was raised to v2; v1 is superseded and the host must
    # no longer accept it. Later raised v2 -> v3, then v3 -> v4.
    ("replace_text_frame_text", 4): "schemas/operations/replace_text_frame_text-v4.schema.json",
    # The style operations graduated to production; later raised v1 -> v2,
    # then v2 -> v3.
    ("set_style_properties", 7): "schemas/operations/set_style_properties-v7.schema.json",
    ("create_paragraph_style", 3): "schemas/operations/create_paragraph_style-v3.schema.json",
    ("reanchor_paragraph_style", 3): "schemas/operations/reanchor_paragraph_style-v3.schema.json",
}


@dataclass
class ProtocolError(RuntimeError):
    """Same reason as `SchemaViolation`, see `schema.py` — **the exception
    class must not be `frozen=True`**, or `unittest` cannot attach a
    traceback, and any test that triggers it turns into a
    `FrozenInstanceError`.
    """

    code: str

    def __str__(self) -> str:
        return self.code


@dataclass(frozen=True)
class ToolConfig:
    executable: pathlib.Path
    executable_sha256: str
    workspace: pathlib.Path
    assets_root: pathlib.Path
    protocol_schema_sha256: str
    operation_registry_sha256: str
    operation_schemas_sha256: tuple[tuple[str, int, str, str], ...]
    schema_lock_sha256: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def create(
        cls,
        executable: pathlib.Path,
        workspace: pathlib.Path,
        assets_root: pathlib.Path,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> "ToolConfig":
        executable = pathlib.Path(executable)
        workspace = pathlib.Path(workspace)
        assets_root = pathlib.Path(assets_root)
        _require_absolute_regular(executable, "HOST_EXECUTABLE_INVALID")
        _require_absolute_directory(workspace, "HOST_WORKSPACE_INVALID")
        _require_absolute_directory(assets_root, "HOST_ASSETS_INVALID")
        if not (0 < timeout_seconds <= DEFAULT_TIMEOUT_SECONDS):
            raise ProtocolError("HOST_TIMEOUT_CONFIG_INVALID")
        request = _read_asset(assets_root, "schemas/protocol/v1/request.schema.json")
        response = _read_asset(assets_root, "schemas/protocol/v1/response.schema.json")
        registry = _read_asset(assets_root, "schemas/operations/registry.json")
        operation_schemas = _load_operation_assets(assets_root, registry)
        return cls(
            executable=executable,
            executable_sha256=_sha256_file(executable),
            workspace=workspace,
            assets_root=assets_root,
            protocol_schema_sha256=_sha256(request + b"\0" + response),
            operation_registry_sha256=_sha256(registry),
            operation_schemas_sha256=operation_schemas,
            schema_lock_sha256=_sha256(
                _read_asset(assets_root, "schemas/schema-lock.json")
            ),
            timeout_seconds=timeout_seconds,
        )

    def verify(self) -> None:
        _require_absolute_regular(self.executable, "HOST_EXECUTABLE_INVALID")
        _require_absolute_directory(self.workspace, "HOST_WORKSPACE_INVALID")
        _require_absolute_directory(self.assets_root, "HOST_ASSETS_INVALID")
        if _sha256_file(self.executable) != self.executable_sha256:
            raise ProtocolError("HOST_EXECUTABLE_HASH_MISMATCH")
        refreshed = ToolConfig.create(
            self.executable,
            self.workspace,
            self.assets_root,
            timeout_seconds=self.timeout_seconds,
        )
        if (
            refreshed.protocol_schema_sha256 != self.protocol_schema_sha256
            or refreshed.operation_registry_sha256 != self.operation_registry_sha256
            or refreshed.operation_schemas_sha256 != self.operation_schemas_sha256
            or refreshed.schema_lock_sha256 != self.schema_lock_sha256
        ):
            raise ProtocolError("HOST_ASSET_HASH_MISMATCH")


@dataclass(frozen=True)
class ToolResult:
    exit_code: int
    response: dict[str, Any]
    stderr_bytes: bytes
    elapsed_millis: int


class RustToolHost:
    """The host validates only the protocol and the artifact; it does not parse ODF package content."""

    def __init__(self, config: ToolConfig) -> None:
        self._config = config
        self._request_schema = StrictSchema(
            json.loads(
                _read_asset(
                    config.assets_root, "schemas/protocol/v1/request.schema.json"
                )
            )
        )
        self._response_schema = StrictSchema(
            json.loads(
                _read_asset(
                    config.assets_root, "schemas/protocol/v1/response.schema.json"
                )
            )
        )
        self._operation_schemas = {
            (name, version): StrictSchema(
                json.loads(_read_asset(config.assets_root, path))
            )
            for name, version, path, _ in config.operation_schemas_sha256
        }

    def invoke(
        self,
        request: dict[str, Any],
        *,
        cancel: threading.Event | None = None,
    ) -> ToolResult:
        self._config.verify()
        try:
            self._request_schema.validate(request)
        except SchemaViolation as error:
            raise ProtocolError("HOST_REQUEST_SCHEMA_INVALID") from error
        for operation in request.get("operations", []):
            schema = self._operation_schemas.get(
                (operation.get("name"), operation.get("operationVersion"))
            )
            if schema is not None:
                try:
                    schema.validate(operation)
                except SchemaViolation as error:
                    raise ProtocolError("HOST_OPERATION_SCHEMA_INVALID") from error
        _validate_request_paths(request)
        request_bytes = json.dumps(
            request, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        if len(request_bytes) > REQUEST_LIMIT:
            raise ProtocolError("HOST_REQUEST_LIMIT")

        started = time.monotonic()
        process = subprocess.Popen(
            [
                os.fspath(self._config.executable),
                "protocol",
                "--workspace",
                os.fspath(self._config.workspace),
                "--assets",
                os.fspath(self._config.assets_root),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self._config.workspace,
            env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            start_new_session=True,
        )
        stdout, stderr, exit_code = _communicate_bounded(
            process,
            request_bytes,
            timeout_seconds=self._config.timeout_seconds,
            cancel=cancel,
        )
        elapsed_millis = max(0, int((time.monotonic() - started) * 1000))
        response = _single_json(stdout)
        try:
            self._response_schema.validate(response)
        except SchemaViolation as error:
            raise ProtocolError("HOST_RESPONSE_SCHEMA_INVALID") from error
        self._verify_response(request, response, exit_code)
        return ToolResult(exit_code, response, stderr, elapsed_millis)

    def _verify_response(
        self,
        request: dict[str, Any],
        response: dict[str, Any],
        exit_code: int,
    ) -> None:
        if response["protocolVersion"] != 1:
            raise ProtocolError("HOST_PROTOCOL_VERSION_MISMATCH")
        if response["requestId"] != request["requestId"]:
            raise ProtocolError("HOST_REQUEST_ID_MISMATCH")
        if response["action"] != request["action"]:
            raise ProtocolError("HOST_ACTION_MISMATCH")

        expected_exit = 0
        if response["status"] == "error":
            expected_exit = {
                "protocol": 2,
                "policy": 2,
                "document": 3,
                "resource": 4,
                "operation": 5,
                "tool": 6,
            }[response["error"]["category"]]
        if exit_code != expected_exit:
            raise ProtocolError("HOST_EXIT_STATUS_MISMATCH")

        provenance = response.get("provenance")
        if provenance is None:
            raise ProtocolError("HOST_PROVENANCE_MISSING")
        if (
            provenance["protocolSchemaSha256"]
            != self._config.protocol_schema_sha256
            or provenance["operationRegistrySha256"]
            != self._config.operation_registry_sha256
            or provenance["schemaLockSha256"] != self._config.schema_lock_sha256
        ):
            raise ProtocolError("HOST_PROVENANCE_MISMATCH")

        if response["status"] != "success":
            return
        source = response["source"]
        if (
            source["path"] != request["source"]
            or source["sha256"] != request["expectedSourceSha256"]
        ):
            raise ProtocolError("HOST_SOURCE_FINGERPRINT_MISMATCH")
        source_path = self._config.workspace / request["source"]
        _require_confined_regular(
            self._config.workspace, source_path, "HOST_SOURCE_ARTIFACT_INVALID"
        )
        if _sha256_file(source_path) != source["sha256"]:
            raise ProtocolError("HOST_SOURCE_ARTIFACT_MISMATCH")

        if request["action"] == "apply" and request["options"]["mode"] == "commit":
            output = response["result"]["output"]
            if output["path"] != request["output"]:
                raise ProtocolError("HOST_OUTPUT_PATH_MISMATCH")
            output_path = self._config.workspace / request["output"]
            _require_confined_regular(
                self._config.workspace, output_path, "HOST_OUTPUT_ARTIFACT_INVALID"
            )
            if (
                _sha256_file(output_path) != output["sha256"]
                or output_path.stat().st_size != output["bytes"]
            ):
                raise ProtocolError("HOST_OUTPUT_FINGERPRINT_MISMATCH")
        if request["action"] == "apply":
            statuses = response["result"]["operations"]
            operations = request["operations"]
            if len(statuses) != len(operations):
                raise ProtocolError("HOST_OPERATION_RESULT_MISMATCH")
            for index, (status, operation) in enumerate(zip(statuses, operations)):
                if (
                    status["index"] != index
                    or status["name"] != operation["name"]
                    or status["operationVersion"] != operation["operationVersion"]
                    or status["normalizedOperation"] != operation
                ):
                    raise ProtocolError("HOST_OPERATION_RESULT_MISMATCH")
                schema = self._operation_schemas.get(
                    (status["name"], status["operationVersion"])
                )
                if schema is not None:
                    try:
                        schema.validate(status["normalizedOperation"])
                    except SchemaViolation as error:
                        raise ProtocolError("HOST_OPERATION_RESULT_SCHEMA_INVALID") from error


def _communicate_bounded(
    process: subprocess.Popen[bytes],
    request: bytes,
    *,
    timeout_seconds: float,
    cancel: threading.Event | None,
) -> tuple[bytes, bytes, int]:
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None
    writer_error: list[BaseException] = []

    def write_request() -> None:
        try:
            process.stdin.write(request)
            process.stdin.close()
        except (BrokenPipeError, OSError) as error:
            writer_error.append(error)

    writer = threading.Thread(target=write_request, daemon=True)
    writer.start()
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout_seconds
    try:
        while selector.get_map():
            if cancel is not None and cancel.is_set():
                _kill_group(process)
                raise ProtocolError("HOST_CANCELLED")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_group(process)
                raise ProtocolError("HOST_TIMEOUT")
            for key, _ in selector.select(min(0.05, remaining)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                target = buffers[key.data]
                target.extend(chunk)
                limit = STDOUT_LIMIT if key.data == "stdout" else STDERR_LIMIT
                if len(target) > limit:
                    _kill_group(process)
                    code = (
                        "HOST_STDOUT_LIMIT"
                        if key.data == "stdout"
                        else "HOST_STDERR_LIMIT"
                    )
                    raise ProtocolError(code)
        remaining = max(0.01, deadline - time.monotonic())
        try:
            exit_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            _kill_group(process)
            raise ProtocolError("HOST_TIMEOUT") from error
    finally:
        selector.close()
        writer.join(timeout=1.0)
        for stream in (process.stdin, process.stdout, process.stderr):
            try:
                stream.close()
            except OSError:
                pass
    if writer_error and not buffers["stdout"]:
        raise ProtocolError("HOST_STDIN_FAILURE")
    return bytes(buffers["stdout"]), bytes(buffers["stderr"]), exit_code


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=2.0)
    except subprocess.TimeoutExpired as error:
        raise ProtocolError("HOST_PROCESS_GROUP_REMAINED") from error


def _single_json(stdout: bytes) -> dict[str, Any]:
    if not stdout.endswith(b"\n") or stdout[:-1].find(b"\n") != -1:
        raise ProtocolError("HOST_STDOUT_FRAMING_INVALID")
    try:
        text = stdout[:-1].decode("utf-8", errors="strict")
        decoder = json.JSONDecoder()
        value, end = decoder.raw_decode(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProtocolError("HOST_STDOUT_JSON_INVALID") from error
    if end != len(text) or not isinstance(value, dict):
        raise ProtocolError("HOST_STDOUT_JSON_INVALID")
    return value


def _validate_request_paths(request: dict[str, Any]) -> None:
    for name in ("source", "output"):
        if name not in request:
            continue
        value = request[name]
        parts = value.split("/")
        if (
            not value
            or value.startswith("/")
            or value.endswith("/")
            or "\\" in value
            or ":" in value
            or "\0" in value
            or any(part in ("", ".", "..") for part in parts)
            or len(parts) > 64
            or len(value.encode("utf-8")) > 4096
        ):
            raise ProtocolError("HOST_PATH_POLICY_REJECTED")
    if request.get("source") == request.get("output"):
        raise ProtocolError("HOST_PATH_POLICY_REJECTED")


def _require_absolute_regular(path: pathlib.Path, code: str) -> None:
    if not path.is_absolute():
        raise ProtocolError(code)
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ProtocolError(code) from error
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise ProtocolError(code)


def _require_absolute_directory(path: pathlib.Path, code: str) -> None:
    if not path.is_absolute():
        raise ProtocolError(code)
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ProtocolError(code) from error
    if not stat.S_ISDIR(metadata.st_mode) or path.is_symlink():
        raise ProtocolError(code)


def _require_confined_regular(root: pathlib.Path, path: pathlib.Path, code: str) -> None:
    _require_absolute_regular(path, code)
    try:
        path.relative_to(root)
    except ValueError as error:
        raise ProtocolError(code) from error


def _read_asset(root: pathlib.Path, relative: str) -> bytes:
    path = root / relative
    _require_confined_regular(root, path, "HOST_ASSET_READ_FAILED")
    try:
        return path.read_bytes()
    except OSError as error:
        raise ProtocolError("HOST_ASSET_READ_FAILED") from error


def _load_operation_assets(
    root: pathlib.Path, registry_bytes: bytes
) -> tuple[tuple[str, int, str, str], ...]:
    try:
        registry = json.loads(registry_bytes.decode("utf-8", errors="strict"))
        entries = registry["productionOperations"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise ProtocolError("HOST_OPERATION_REGISTRY_INVALID") from error
    if not isinstance(entries, list) or len(entries) != len(PRODUCTION_OPERATION_ASSETS):
        raise ProtocolError("HOST_OPERATION_REGISTRY_INVALID")
    observed = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ProtocolError("HOST_OPERATION_REGISTRY_INVALID")
        key = (entry.get("name"), entry.get("operationVersion"))
        expected_path = PRODUCTION_OPERATION_ASSETS.get(key)
        if (
            expected_path is None
            or entry.get("production") is not True
            or entry.get("schemaPath") != expected_path
        ):
            raise ProtocolError("HOST_OPERATION_REGISTRY_INVALID")
        schema_bytes = _read_asset(root, expected_path)
        schema_sha256 = _sha256(schema_bytes)
        if entry.get("schemaSha256") != schema_sha256:
            raise ProtocolError("HOST_OPERATION_SCHEMA_HASH_MISMATCH")
        try:
            schema_document = json.loads(schema_bytes.decode("utf-8", errors="strict"))
            if not isinstance(schema_document, dict):
                raise TypeError
            StrictSchema(schema_document)
        except (UnicodeDecodeError, json.JSONDecodeError, SchemaViolation, TypeError) as error:
            raise ProtocolError("HOST_OPERATION_SCHEMA_INVALID") from error
        observed.append((key[0], key[1], expected_path, schema_sha256))
    if len({(name, version) for name, version, _, _ in observed}) != len(observed):
        raise ProtocolError("HOST_OPERATION_REGISTRY_INVALID")
    return tuple(observed)


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise ProtocolError("HOST_ARTIFACT_READ_FAILED") from error
    return digest.hexdigest()


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()
