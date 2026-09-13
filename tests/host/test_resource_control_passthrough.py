# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0055：資源／控制類核心碼不再被上層臂吞掉。

本檔釘的是 **ADR-0055 §5.2 中可用自然 fixture 端到端量測的鍵**
（`T3`／`T3b`／`T5`／`S1`）。直餵層的鍵（`T1`／`T2`／`T2b`／`T4`／`T6`）在
`crates/odf-tool/src/protocol/engine.rs` 與 `crates/odf-core/src/repair.rs`
的 Rust 測試裡——協定面沒有取消的產生者、也沒有 limits 注入點
（`ResourceLimits::default()` 硬編碼於引擎內），那幾格**無法端到端**。

兩件必須寫在前面的事：

1. **fixture 一律執行期生成，不得落進 `fixtures/`。**
   `test_validate_verdict_availability.py` 的母體是 `fixtures/` 遞迴 glob，
   其 `T2` 要求每一份都交出 `result`；本檔的深巢狀／malformed fixture
   會回 tool_failure，落進 `fixtures/` 會直接弄壞那個測試，並使該檔的
   母體計數漂移。

2. **重建 ZIP 必須逐 entry 保留原 `ZipInfo`。**
   以 `writestr(name, data)` 用純字串名重建，會把 `Configurations2/` 這類
   **目錄項**變成**檔案項**，得到 `ZIP_ENTRY_DIRECTORY_HAS_PAYLOAD`／
   `ODF_MANIFEST_RESOURCE_MISSING` 的誤導性結果——那是 fixture 的錯，
   不是受測物的行為。ADR-0055 §5.2 登錄過這個陷阱（兩方都踩過）。

`T5` 是 ADR-0057 引進的假碼回歸的**關閉證據**：在 ADR-0055 之前，
超 entry 上限的套件走 protocol `validate` 會拿到 `RESOURCE_DEADLINE_EXCEEDED`，
而 `cause` 是 `LIMIT_ENTRY_COUNT_EXCEEDED`——沒有任何 deadline 被超過。
"""
import copy
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
CORPUS_MIN = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
REPAIR_CONVERGE = ROOT / "fixtures/p7/repair/P7-REPAIR-CONVERGE.odt"

# converge 的 production 版本自 registry 取，**不寫死**——寫死的版本在升版後
# 會被 protocol 的版本閘擋成 `PROTOCOL_INVALID_REQUEST`，使本檔宣稱在測的
# 資源碼路徑一步都沒跑到（ADR-0066 落地時實際發生過）。
CONVERGE_VERSION = next(
    entry["operationVersion"]
    for entry in json.loads(
        (ROOT / "schemas/operations/registry.json").read_text()
    )["repairOperations"]
    if entry["name"] == "converge_duplicate_automatic_styles" and entry.get("production")
)

# `limits.rs` 的固定邊界；本檔只跨過它們，不改它們。
MAX_XML_DEPTH = 256
MAX_XML_ATTRIBUTES_PER_ELEMENT = 1024
MAX_ENTRIES = 10_000


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rewrite_part(source: pathlib.Path, target: pathlib.Path, part: str, mutate) -> str:
    """逐 entry 保留原 `ZipInfo` 重建 ZIP，只換掉 `part` 的位元組。

    `compress_size` 必須重設——它是舊資料的長度，留著會使新 entry 讀不出來。
    """
    with zipfile.ZipFile(source) as archive:
        entries = [(copy.copy(info), archive.read(info.filename)) for info in archive.infolist()]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if info.filename == part:
                data = mutate(data)
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
    return sha256(target.read_bytes())


# 插入的元素一律**不帶前綴**。帶前綴（例如 `text:`）會先撞上
# `XML_UNBOUND_PREFIX`——那是 XML **格式**群的碼，會被 §3.2 正確地維持收攏，
# 於是量到的根本不是想量的邊界。這一點在第一次執行時實際發生過。
def deepen(depth: int, closing: bytes):
    """在 `closing` 之前插入 `depth` 層巢狀元素，跨過深度上限。"""
    nest = b"<d>" * depth + b"x" + b"</d>" * depth
    return lambda data: data.replace(closing, nest + closing, 1)


def widen(count: int, closing: bytes):
    """插入一個帶 `count` 個屬性的單一元素，跨過單元素屬性數上限。"""
    attributes = b" ".join(f'a{index}="v"'.encode() for index in range(count))
    element = b"<w " + attributes + b"/>"
    return lambda data: data.replace(closing, element + closing, 1)


def malform(closing: bytes):
    """插入一個永不閉合的元素，使該 part 不是 well-formed。"""
    return lambda data: data.replace(closing, b"<d>", 1)


class ResourceControlPassthroughTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-passthrough-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    # --- request 建構 -------------------------------------------------

    def validate_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "adr0055-validate",
            "action": "validate",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "options": {"validationProfile": "strict-odf"},
        }

    def repair_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "adr0055-repair",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "converge_duplicate_automatic_styles",
                    "operationVersion": CONVERGE_VERSION,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": "paragraph",
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": "plan"},
        }

    # --- fixture 生成 -------------------------------------------------

    def stage_deep_styles(self, name: str = "deep-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            deepen(MAX_XML_DEPTH + 44, b"</office:styles>"),
        )

    def stage_wide_styles(self, name: str = "wide-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            widen(MAX_XML_ATTRIBUTES_PER_ELEMENT + 1, b"</office:styles>"),
        )

    def stage_malformed_styles(self, name: str = "malformed-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            malform(b"</office:styles>"),
        )

    def stage_entry_flood(self, name: str = "flood.odt") -> str:
        target = self.workspace / name
        shutil.copyfile(CORPUS_MIN, target)
        with zipfile.ZipFile(target) as archive:
            existing = len(archive.infolist())
        with zipfile.ZipFile(target, "a", zipfile.ZIP_DEFLATED) as archive:
            for index in range(MAX_ENTRIES + 1 - existing):
                archive.writestr(f"Filler/{index}.bin", b"x")
        return sha256(target.read_bytes())

    def assert_boundary(self, response: dict, cause_prefix: str) -> None:
        """公開碼為 `RESOURCE_VALIDATION_LIMIT`，具體邊界經 `cause` 帶出。

        **刻意不斷言 `diagnostics[].part`**：`xml.rs` 的 `part_error()` 與
        `enforce_limit()` 對所有 preflight 錯誤硬編碼 `.part("content.xml")`，
        對 `styles.xml` 的違規而言那是**假值**。ADR-0055 §6 第 6 項登錄為
        獨立後續項（影響 `validate`／`project`／`repair` 三個面，且修法形狀未定），
        §6.1 說明為何不在 ADR-0055 內順手修。**不得在此釘住一個含假值的診斷。**
        """
        self.assertEqual(response["error"]["code"], "RESOURCE_VALIDATION_LIMIT")
        self.assertEqual(response["error"]["category"], "resource")
        self.assertIs(response["error"]["retryable"], False)
        diagnostics = response["diagnostics"]
        self.assertTrue(diagnostics, "摺疊碼必須附上可定位的診斷（ADR-0027）")
        diagnostic = diagnostics[0]
        self.assertEqual(diagnostic["code"], "ODF_VALIDATION_RESOURCE_LIMIT")
        self.assertEqual(diagnostic["category"], "resourceLimit")
        self.assertTrue(
            diagnostic["cause"].split(":", 1)[0] == cause_prefix,
            f"cause 必須指出是哪一道邊界，實得 {diagnostic['cause']!r}",
        )

    # --- T3／T3b：`repair` 後置條件路徑 -------------------------------

    def test_t3_後置投影的深度上限回資源碼而非操作前提不支援(self) -> None:
        source_sha256 = self.stage_deep_styles()
        result = self.host.invoke(self.repair_request("deep-styles.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_DEPTH")
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

    def test_t3b_後置投影的單元素屬性數上限同樣回資源碼(self) -> None:
        source_sha256 = self.stage_wide_styles()
        result = self.host.invoke(self.repair_request("wide-styles.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_ATTRIBUTES")

    # --- S1：真值分裂的可觀測對照 ------------------------------------

    def test_s1_同一路徑上的xml格式失敗仍為操作前提不支援(self) -> None:
        """ADR-0055 §3.2：XML **格式**群維持收攏臂——現行公開碼與訊息**為真**。

        與 `T3` 共用同一條路徑、只差輸入形狀。這一格把「真值分裂」
        （限制群為假、格式群為真）變成可觀測的對照，而不是一句沒有反例的宣稱。
        """
        source_sha256 = self.stage_malformed_styles()
        result = self.host.invoke(
            self.repair_request("malformed-styles.odt", source_sha256)
        )

        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(
            result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        self.assertEqual(
            result.response["error"]["message"],
            "The repair cannot build a verification basis from the source",
            "β 巢狀 fallback（ADR-0051 §3.2）；**不是** γ 的那句",
        )
        self.assertEqual(len(result.response["diagnostics"]), 0)

    # --- T5：`validate` 面（ADR-0057 回歸的關閉證據）-------------------

    def test_t5i_validate的entry數上限回validation_limit而非deadline(self) -> None:
        """**ADR-0057 回歸的關閉證據。**

        ADR-0057 讓 `validate` 的 package 層失敗走完 `validate_package()`，
        使這條路徑首次可達；而它落入的臂當時一律發 `RESOURCE_DEADLINE_EXCEEDED`。
        沒有任何 deadline 被超過——那是假碼。
        """
        source_sha256 = self.stage_entry_flood()
        result = self.host.invoke(self.validate_request("flood.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assertNotEqual(
            result.response["error"]["code"],
            "RESOURCE_DEADLINE_EXCEEDED",
            "沒有任何 deadline 被超過（ADR-0055 §2.3 的回歸）",
        )
        self.assert_boundary(result.response, "LIMIT_ENTRY_COUNT_EXCEEDED")

    def test_t5ii_validate的xml深度上限同樣回validation_limit(self) -> None:
        source_sha256 = self.stage_deep_styles("deep-validate.odt")
        result = self.host.invoke(self.validate_request("deep-validate.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_DEPTH")


if __name__ == "__main__":
    unittest.main()
