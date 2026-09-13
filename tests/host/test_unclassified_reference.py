# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0035 §4 gate 6：未分類樣式引用的**消費端視角**。

核心測試已證明拒絕會發生。本檔驗的是不同的東西：
「**為什麼被拒**」真的到得了呼叫端。ADR-0034 §2.7.1 第 5 項記錄的缺陷正是
「core 知道原因、protocol 把它吞掉」——呼叫端只拿到一個公開碼，
而當時那個碼是 `SOURCE_DOCUMENT_INVALID`，既不說「你的來源有我們不支援的
東西」也不說「引擎壞了」。core 端的斷言看不到那道轉換。

**ADR-0048／0049 之後，承載者換了。** 公開碼成為
`PROJECTION_SOURCE_UNSUPPORTED`（自己就區分了那兩件事，對照
`TOOL_INTERNAL_FAILURE`），具體原因由**逐 cause 的靜態訊息**帶出，
而 `diagnostics[]` **刻意為空**——附診斷的登錄理由已被新碼清償
（ADR-0049 §3.2），而凍結的 8 值 diagnostic category **無一為真**
（同 §2.2）。本檔因此改為釘住新的承載者，**目的不變**。

**已知的縮小**：`cause` 的**機器可讀**三元組（碼＋定位＋part）不再上浮。
訊息是人讀／模型讀的通道，`spec/07` §5 明定程式不得依它分支。
該取捨與其回退路徑登錄於 ADR-0049 §3.3 與 §6 第 1 項。
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/projection"

UNCLASSIFIED = "P7-PROJ-UNCLASSIFIED-REF.odt"
COLUMN_DEFAULT = "P7-PROJ-COLUMN-DEFAULT.odt"
STYLED_TABLE = "P7-PROJ-STYLED-TABLE.odt"


class UnclassifiedReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-unclassified-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def project(self, fixture: str) -> object:
        shutil.copyfile(FIXTURES / fixture, self.workspace / fixture)
        digest = hashlib.sha256((self.workspace / fixture).read_bytes()).hexdigest()
        return self.host.invoke({
            "protocolVersion": 1,
            "requestId": "adr0035-host",
            "action": "project",
            "source": fixture,
            "expectedSourceSha256": digest,
            "options": {},
        })

    def test_未分類引用被拒且原因到得了呼叫端(self) -> None:
        """ADR-0048／0049：拒絕的理由由**公開碼＋訊息**承載，不再由診斷承載。"""
        result = self.project(UNCLASSIFIED)
        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "error")

        error = result.response["error"]
        self.assertEqual(error["code"], "PROJECTION_SOURCE_UNSUPPORTED")
        # 逐 cause 的靜態訊息（ADR-0048 §4.1.1）——它是把這一格
        # 與其他五個投影拒絕原因區分開來的東西。
        self.assertEqual(
            error["message"],
            "The projection cannot classify a style reference in the source",
        )
        # envelope 的其餘欄位未被本批動到（ADR-0048 §4.2）。
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(error["category"], "document")
        self.assertFalse(error["retryable"])
        # ADR-0049 §3.1：**刻意**為空。凍結的 8 值 diagnostic category
        # 對「投影不支援這份來源」無一為真，附診斷就必然有一欄說假話。
        self.assertEqual(result.response["diagnostics"], [], result.response)

    def test_投影的文件相依拒絕彼此可區分(self) -> None:
        """ADR-0034 §2.7.1 第 5 項要防的性質仍成立，換了承載者。

        該項要防的是「你的文件用了未實作的來源」與「引擎壞了」不可區分。
        **公開碼現在自己就做了那個區分**（對照 `TOOL_INTERNAL_FAILURE`），
        而**兩個不同的投影拒絕原因彼此**由訊息區分——本測試釘住後者，
        因為前者若失守，這兩格會退回同一個 `SOURCE_DOCUMENT_INVALID`。
        """
        column = self.project(COLUMN_DEFAULT)
        self.assertNotEqual(column.exit_code, 0, column.response)
        self.assertEqual(
            column.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED"
        )
        self.assertEqual(
            column.response["error"]["message"],
            "The projection does not support a table default cell style source",
        )
        self.assertEqual(column.response["diagnostics"], [], column.response)

        # 同一個公開碼、不同的原因 ⇒ 訊息必須不同，否則兩格不可區分。
        unclassified = self.project(UNCLASSIFIED)
        self.assertEqual(
            unclassified.response["error"]["code"],
            column.response["error"]["code"],
        )
        self.assertNotEqual(
            unclassified.response["error"]["message"],
            column.response["error"]["message"],
        )

    def test_已分類的文件不受掃描影響(self) -> None:
        """掃描是 fail-closed，不是「凡有樣式引用就拒」。"""
        result = self.project(STYLED_TABLE)
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["result"]["kind"], "project")
        self.assertGreater(result.response["result"]["stats"]["nodeCount"], 0)


if __name__ == "__main__":
    unittest.main()
