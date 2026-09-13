# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0058：套件內參照路徑語意——四子題同批。

本檔釘的是 ADR-0058 §5.2 中**端對端可行使**的鍵。
`T4`／`T5`（segment provenance 與解碼順序）在協定面**不可行使**——
掃描域凍結為 `STANDARD_PARTS` 五個 part，帶 `%` 的目錄名永不被掃——
那兩鍵由 `crates/odf-core/src/validation.rs` 的 Rust 單元測試以直呼覆蓋，
且該處明文登錄「只證明若該狀態發生則解析正確，不證明該狀態會發生」。

**fixture 一律執行期生成**，不落 `fixtures/`：那個目錄是
`test_validate_verdict_availability.py` 與 `EXP-P7-0nn` `S3` 的母體。

**重建 ZIP 必須逐 entry 保留原 `ZipInfo`**：以 `writestr(name, data)` 用純字串名
重建會把目錄項變成檔案項，得到誤導性結果（ADR-0055 §5.2 登錄過的陷阱）。
"""
import copy
import hashlib
import os
import pathlib
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"

XLINK = 'xmlns:xlink="http://www.w3.org/1999/xlink"'
DRAW = 'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"

SUB_CONTENT = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<office:document-content'
    b' xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
    b' office:version="1.3"><office:body><office:text/></office:body>'
    b"</office:document-content>"
)
PNG = bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def draw_object(href: str) -> str:
    return (
        f'<draw:frame {DRAW}><draw:object {XLINK} xlink:href="{href}"'
        ' xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>'
        "</draw:frame>"
    )


def draw_image(href: str) -> str:
    return (
        f'<draw:frame {DRAW}><draw:image {XLINK} xlink:href="{href}"'
        ' xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>'
        "</draw:frame>"
    )


def build(
    target: pathlib.Path,
    *,
    content_inject: str | None = None,
    manifest_inject: str | None = None,
    extra_entries: tuple[tuple[str, bytes], ...] = (),
) -> str:
    with zipfile.ZipFile(BASE) as archive:
        entries = [
            (copy.copy(info), archive.read(info.filename)) for info in archive.infolist()
        ]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if content_inject and info.filename == "content.xml":
                data = data.decode().replace(
                    "</office:text>", content_inject + "</office:text>", 1
                ).encode()
            if manifest_inject and info.filename == "META-INF/manifest.xml":
                data = data.decode().replace(
                    "</manifest:manifest>", manifest_inject + "</manifest:manifest>", 1
                ).encode()
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
        for name, payload in extra_entries:
            out.writestr(name, payload)
    return sha256(target.read_bytes())


def file_entry(path: str, media_type: str) -> str:
    return (
        f'<manifest:file-entry manifest:full-path="{path}"'
        f' manifest:media-type="{media_type}"/>'
    )


class ReferencePathSemanticsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-refpath-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, name: str, digest: str) -> dict:
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "adr0058",
                "action": "validate",
                "source": name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def summary(self, result) -> tuple[bool | None, list[tuple[str, str | None]]]:
        payload = result.response.get("result") or {}
        validation = payload.get("validation") or {}
        diagnostics = [
            (item["code"], item.get("cause")) for item in result.response.get("diagnostics", [])
        ]
        return validation.get("valid"), diagnostics

    def assert_no_reference_diagnostic(self, result, *, require_valid: bool = True) -> None:
        """**`require_valid` 不可省略。**

        只斷言「沒有參照 diagnostic」會**空洞通過**：若整包在更早的 manifest 閘
        就被拒（例如 ADR-0058 之前對字面 `%` 宣告的 `PERCENT_ENCODING_INVALID`），
        參照檢查根本沒跑，斷言自然成立。`T3b` 在反向控制中就是這樣假通過的。
        """
        valid, diagnostics = self.summary(result)
        if require_valid:
            self.assertIs(valid, True, f"diagnostics={diagnostics}")
        offending = [
            item
            for item in diagnostics
            if item[0] in {"ODF_REFERENCE_MISSING", "ODF_EXTERNAL_REFERENCE"}
            or item[1]
            in {"ODF_REFERENCE_PATH_INVALID", "ODF_PACKAGE_REFERENCE_MISSING"}
        ]
        self.assertEqual(offending, [], f"valid={valid} diagnostics={diagnostics}")

    def assert_reference_diagnostic(self, result, code: str, cause: str | None = None) -> None:
        """`ODF_REFERENCE_PATH_INVALID` 是 **cause**，公開碼是 `ODF_PACKAGE_INVALID`。

        第一版把 cause 當成 code 斷言，三格紅掉——記在這裡，別再犯。
        """
        _, diagnostics = self.summary(result)
        if cause is None:
            self.assertIn(code, [item[0] for item in diagnostics], diagnostics)
        else:
            self.assertIn((code, cause), diagnostics, diagnostics)

    # --- T1／T1b：目錄目標（§3.4）----------------------------------

    def test_t1_參照指向套件內目錄不再判dangling(self) -> None:
        """ODF Packages §3.7 步驟 12：「a file **or directory** name within the package」。

        `./Object 1` 是 LibreOffice 對內嵌物件的標準序列化形；
        M0 基準 corpus 的 `calc-department-budget/artifact.ots` 逐字寫它。
        """
        digest = build(
            self.workspace / "dir.odt",
            content_inject=draw_object("./Object 1"),
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
            ),
            extra_entries=(("Object 1/content.xml", SUB_CONTENT),),
        )
        self.assert_no_reference_diagnostic(self.validate("dir.odt", digest))

    def test_t1b_同前綴的檔案不得使目錄看似存在(self) -> None:
        """§4 負向第 5 項的釘樁：必須比對 `<target>/` 而非 `<target>`。

        `Object 1x/a.png` 存在，但 `Object 1` 這個目錄不存在。
        """
        digest = build(
            self.workspace / "pathological.odt",
            content_inject=draw_object("./Object 1"),
            manifest_inject=file_entry("Object 1x/a.png", "image/png"),
            extra_entries=(("Object 1x/a.png", PNG),),
        )
        self.assert_reference_diagnostic(
            self.validate("pathological.odt", digest), "ODF_REFERENCE_MISSING"
        )

    # --- T2：manifest 面不再解碼（§3.2）----------------------------

    def test_t2_manifest的字面百分號不再被拒(self) -> None:
        """`Pictures/100%.png` 是合法 ZIP filename。

        APPNOTE 6.2.0（三版 ODF 的 `[ZIP]` 逐字引用者）全文零 `%`／escape 規則；
        §4.16.4 明定 `full-path` 為 ZIP central directory 的 filename 記法、型別 `string`。
        """
        digest = build(
            self.workspace / "pct-manifest.odt",
            manifest_inject=file_entry("Pictures/100%.png", "image/png"),
            extra_entries=(("Pictures/100%.png", PNG),),
        )
        valid, diagnostics = self.summary(self.validate("pct-manifest.odt", digest))
        self.assertNotIn(
            "ODF_PACKAGE_INVALID",
            [item[0] for item in diagnostics],
            f"合法的字面 % 檔名不得被拒：{diagnostics}",
        )
        self.assertIs(valid, True, diagnostics)

    # --- T3／T3b：參照面解碼（§3.2／§3.3）--------------------------

    def test_t3_href的百分號解碼後命中字面entry(self) -> None:
        digest = build(
            self.workspace / "pct-href.odt",
            content_inject=draw_image("Pictures/a%20b.png"),
            manifest_inject=file_entry("Pictures/a b.png", "image/png"),
            extra_entries=(("Pictures/a b.png", PNG),),
        )
        self.assert_no_reference_diagnostic(self.validate("pct-href.odt", digest))

    def test_t3b_百分之二十五解碼為字面百分號(self) -> None:
        digest = build(
            self.workspace / "pct25.odt",
            content_inject=draw_image("Pictures/a%25b.png"),
            manifest_inject=file_entry("Pictures/a%b.png", "image/png"),
            extra_entries=(("Pictures/a%b.png", PNG),),
        )
        self.assert_no_reference_diagnostic(self.validate("pct25.odt", digest))

    def test_accepted_edge_字面百分號的href判path_invalid(self) -> None:
        """§3.3.4 的 accepted edge：**valid → invalid**，不是 dangling。

        `%​.p` 中 `.` 非 hex ⇒ 不符 `pct-encoded = "%" HEXDIG HEXDIG` ⇒ 不是合法 IRI。
        RFC 3987 §3.1 明文 `%` **MUST NOT** 被寬容前處理（對照：空白 **MAY**）。
        依規範該 href 本來就應寫 `%25`。
        """
        digest = build(
            self.workspace / "literal-pct-href.odt",
            content_inject=draw_image("Pictures/100%.png"),
            manifest_inject=file_entry("Pictures/100%.png", "image/png"),
            extra_entries=(("Pictures/100%.png", PNG),),
        )
        self.assert_reference_diagnostic(
            self.validate("literal-pct-href.odt", digest),
            "ODF_PACKAGE_INVALID",
            "ODF_REFERENCE_PATH_INVALID",
        )

    # --- T6：`.` 在非根 part（§3.5 的行為翻轉）---------------------

    def test_t6_點在非根part不再判dangling(self) -> None:
        """覆核以探針查出初稿漏列的行為翻轉。

        `resolve_package_reference()` 舊實作對 `.` 只在**根** part 回零 diagnostic；
        `META-INF/manifest.xml` 這個子目錄 part 會回 `Ok(Some("META-INF"))` 而落入
        dangling 檢查 ⇒ error。
        """
        digest = build(
            self.workspace / "dot-manifest.odt",
            manifest_inject=f'<manifest:encrypted-key xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="."/>',
        )
        result = self.validate("dot-manifest.odt", digest)
        _, diagnostics = self.summary(result)
        self.assertNotIn(
            "ODF_REFERENCE_MISSING",
            [item[0] for item in diagnostics],
            f"`.` 解析結果＝part 自身目錄，該目錄必然存在：{diagnostics}",
        )

    # --- S1／S2：不變的部分 ----------------------------------------

    def test_s1_四個零診斷形皆維持零診斷(self) -> None:
        for label, href, valid in [
            ("fragment", "#Frame1", True),
            # `?x` 過不了 RelaxNG 的 `anyIRI`——那是 **schema 層**的事實，
            # 與參照語意無關。參照檢查在 schema 之前就跑完了，故本格
            # **不是空洞通過**：下面另行斷言剩餘 diagnostic 全為 schema 類。
            ("query", "?x", False),
            ("dot-root", ".", True),
            ("to-root", "Pictures/..", True),
        ]:
            with self.subTest(label):
                name = f"s1-{label}.odt"
                digest = build(self.workspace / name, content_inject=draw_image(href))
                result = self.validate(name, digest)
                self.assert_no_reference_diagnostic(result, require_valid=valid)
                if not valid:
                    _, diagnostics = self.summary(result)
                    self.assertTrue(diagnostics, "必須有 diagnostic，否則本格無意義")
                    self.assertEqual(
                        {item[0] for item in diagnostics},
                        {"ODF_SCHEMA_INVALID"},
                        f"只允許 schema 層失敗，證明管線走過參照階段：{diagnostics}",
                    )

    def test_s2_絕對路徑與冒號維持error(self) -> None:
        """ADR-0043 §6.3 的刻意偏離未被本 ADR 動到。"""
        for label, href in [("absolute", "/a.png"), ("colon", "./a:b")]:
            with self.subTest(label):
                name = f"s2-{label}.odt"
                digest = build(self.workspace / name, content_inject=draw_image(href))
                self.assert_reference_diagnostic(
                    self.validate(name, digest),
                    "ODF_PACKAGE_INVALID",
                    "ODF_REFERENCE_PATH_INVALID",
                )


if __name__ == "__main__":
    unittest.main()
