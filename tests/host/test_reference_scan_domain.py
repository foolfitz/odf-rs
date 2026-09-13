# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0059：參照掃描域放寬為「每一個內容為 well-formed XML 的 ZIP entry」。

本檔釘的是域 5 放寬的**變更集合**與**它不得波及的其他六個域**。

承重案例：子文件（`Object 1/content.xml`）內的懸空 `draw:image`
（`xlink:actuate="onLoad"` ⇒ 依 ADR-0041 為 **error**）舊實作掃不到，
使整份文件被判 `valid`。**那不是少一則 warning，是翻 verdict。**

**fixture 一律執行期生成**，不落 `fixtures/`。
**重建 ZIP 逐 entry 保留原 `ZipInfo`**（ADR-0055 §5.2 的陷阱）。
"""
import copy
import hashlib
import os
import pathlib
import tempfile
import time
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
LARGE = ROOT / "fixtures/corpus/CORPUS-LARGE.ods"

XLINK = 'xmlns:xlink="http://www.w3.org/1999/xlink"'
DRAW = 'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"


def sub_document(body: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<office:document-content xmlns:office="{OFFICE}"'
        f' xmlns:text="{TEXT}" {DRAW} {XLINK} office:version="1.3">'
        f"<office:body><office:text>{body}</office:text></office:body>"
        "</office:document-content>"
    ).encode()


def draw_image(href: str, actuate: str = "onLoad") -> str:
    return (
        f'<draw:frame><draw:image xlink:href="{href}" xlink:type="simple"'
        f' xlink:show="embed" xlink:actuate="{actuate}"/></draw:frame>'
    )


def file_entry(path: str, media_type: str) -> str:
    return (
        f'<manifest:file-entry manifest:full-path="{path}"'
        f' manifest:media-type="{media_type}"/>'
    )


def build(target, *, manifest_inject=None, extra=()):
    with zipfile.ZipFile(BASE) as archive:
        entries = [(copy.copy(i), archive.read(i.filename)) for i in archive.infolist()]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if manifest_inject and info.filename == "META-INF/manifest.xml":
                data = data.decode().replace(
                    "</manifest:manifest>", manifest_inject + "</manifest:manifest>", 1
                ).encode()
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
        for name, payload in extra:
            out.writestr(name, payload)
    return hashlib.sha256(pathlib.Path(target).read_bytes()).hexdigest()


class ReferenceScanDomainTests(unittest.TestCase):
    def setUp(self):
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-scandomain-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self):
        self.temporary.cleanup()

    def validate(self, name, digest):
        return self.host.invoke({
            "protocolVersion": 1, "requestId": "adr0059", "action": "validate",
            "source": name, "expectedSourceSha256": digest,
            "options": {"validationProfile": "strict-odf"}})

    def summary(self, result):
        payload = result.response.get("result") or {}
        validation = payload.get("validation") or {}
        return validation.get("valid"), [
            (d["code"], d.get("cause"), d.get("part"), d["severity"])
            for d in result.response.get("diagnostics", [])
        ]

    def subdocument_package(self, name, body):
        return build(
            self.workspace / name,
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
            ),
            extra=(("Object 1/content.xml", sub_document(body)),),
        )

    # --- T1／T2：域 5 的變更集合 ---------------------------------

    def test_t1_子文件內的懸空onload參照被偵測(self):
        digest = self.subdocument_package("t1.odt", draw_image("Pictures/absent.png"))
        valid, diagnostics = self.summary(self.validate("t1.odt", digest))
        self.assertIn(
            ("ODF_REFERENCE_MISSING", "ODF_PACKAGE_REFERENCE_MISSING",
             "Object 1/content.xml", "error"),
            diagnostics,
            f"子文件的懸空 onLoad 參照必須被偵測：{diagnostics}")
        self.assertIs(valid, False, "onLoad 懸空依 ADR-0041 為 error ⇒ 整份 invalid")

    def test_t2_子文件內的存在參照不誤報(self):
        """**放寬前這一格是空洞通過的**（子文件根本沒被掃 ⇒ 當然沒有診斷）。

        放寬後它才有內容，而且它同時行使 ADR-0058 的**解析基底**：
        href `Pictures/p.png` 寫在 `Object 1/content.xml` 裡，
        必須以 **part 所在目錄**為基底解析成 `Object 1/Pictures/p.png` 才命中。
        若基底錯成封裝根，本格會失敗。
        """
        digest = build(
            self.workspace / "t2.odt",
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
                + file_entry("Object 1/Pictures/p.png", "image/png")),
            extra=(("Object 1/content.xml", sub_document(draw_image("Pictures/p.png"))),
                   ("Object 1/Pictures/p.png",
                    bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32)))
        valid, diagnostics = self.summary(self.validate("t2.odt", digest))
        self.assertNotIn("ODF_REFERENCE_MISSING", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

    # --- F1：fail-open 界限（§2.3）--------------------------------

    def test_f1_非wellformed的額外entry跳過且零診斷(self):
        """ADR-0059 §2.3 的**具名 fail-open 界限**。

        對它發 `ODF_XML_MALFORMED` 等於連帶放寬域 2（well-formedness 診斷面）
        ——那是另一個域、須另一份 ADR。三個母體上這條路徑**零見證**
        （`fixtures/` 106、M0 基準 3、LibreOffice 26.2 新存 1），
        故界限只能以本合成 fixture 釘住。
        """
        # 放寬前這一格同樣是空洞通過的——那個 entry 根本沒被讀。
        digest = build(
            self.workspace / "f1.odt",
            manifest_inject=file_entry("Extra/broken.xml", "text/xml"),
            extra=(("Extra/broken.xml", b'<?xml version="1.0"?><open>'),))
        valid, diagnostics = self.summary(self.validate("f1.odt", digest))
        self.assertNotIn("ODF_XML_MALFORMED", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, f"fail-open：跳過且不影響判定：{diagnostics}")

    # --- S1／S2：其他域**未被連帶放寬** ---------------------------

    def test_s1_域4未被連帶放寬_manifest_rdf不發版本診斷(self):
        """`manifest.rdf` 實測存在於 80/106 fixture 與 LibreOffice 新存文件。

        它是 well-formed 且無 `office:version` ⇒ 若域 4（版本宣告）被連帶放寬，
        每一份都會發 `ODF_VERSION_UNSUPPORTED`（error），約 89 份整批翻面。
        """
        # 底 fixture **本來就含** `manifest.rdf`（實查：`CORPUS-ODT-MIN.odt` 的
        # 9 個 entry 之一）。第一版在此又加了一個，撞出 `ZIP_ENTRY_EXACT_DUPLICATE`
        # ——那是 fixture 的錯，不是受測物的行為。直接用既有的那個即可。
        digest = build(self.workspace / "s1.odt")
        with zipfile.ZipFile(self.workspace / "s1.odt") as archive:
            self.assertIn("manifest.rdf", archive.namelist(), "底 fixture 須含 manifest.rdf")
            self.assertNotIn(b"xlink", archive.read("manifest.rdf"),
                             "本鍵要證明它進了域 5 卻不發診斷；若它帶 xlink 則另當別論")
        valid, diagnostics = self.summary(self.validate("s1.odt", digest))
        self.assertNotIn("ODF_VERSION_UNSUPPORTED", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

    def test_s2_域6未被連帶放寬_子文件不進schema驗證(self):
        digest = self.subdocument_package(
            "s2.odt", '<text:p xmlns:text="' + TEXT + '">ok</text:p>')
        result = self.validate("s2.odt", digest)
        payload = (result.response.get("result") or {}).get("validation") or {}
        parts = [p["part"] for p in payload.get("validatedParts", [])]
        self.assertNotIn("Object 1/content.xml", parts,
                         f"域 6 未放寬——子文件不得進 schema 驗證：{parts}")

    # --- M1：五類具名 fail-open 排除（ADR-0059 §2.3.1）-------------

    def test_m1_域的五類具名排除逐類跳過且零診斷(self):
        """域的真實界線是「嗅探 ＋ preflight 接受」，**比 well-formed 窄**。

        獨立覆核 M1 以五個探針證偽了初稿的「與 `RULES.md` §1.1 同構」宣稱，
        本方複現：五類各塞一個**懸空 `onLoad` 參照**（翻 verdict 級），
        本實作皆回 `valid: true` 零診斷；而對側 oracle 的判定式
        （`reimpl.py` 的 `ET.fromstring`）**五類全接受**。

        ⇒ 這五類是與 §2.3 同格的具名 fail-open 界限，
        且必須在 `EXP-P7-021` 預先登錄為**預期分歧類**——
        否則差分會把域的差異誤計為判定的差異。
        """
        dangling = draw_image("MISSING.png")
        body = (
            f'<office:document-content xmlns:office="{OFFICE}"'
            f' xmlns:text="{TEXT}" {DRAW} {XLINK} office:version="1.3">'
            f"<office:body><office:text>{dangling}</office:text></office:body>"
            "</office:document-content>"
        )
        cases = {
            "utf16": ('<?xml version="1.0" encoding="UTF-16"?>' + body).encode("utf-16"),
            "leading-space": b" " * 100 + body.encode(),
            "declared-latin1": b'<?xml version="1.0" encoding="ISO-8859-1"?>' + body.encode(),
            "doctype": b'<?xml version="1.0"?><!DOCTYPE office:document-content>'
            + body.encode(),
            "deep": body.replace(
                dangling, "<d>" * 300 + dangling + "</d>" * 300
            ).encode(),
        }
        for label, payload in cases.items():
            with self.subTest(label):
                name = f"m1-{label}.odt"
                digest = build(
                    self.workspace / name,
                    manifest_inject=file_entry("Extra/x.xml", "text/xml"),
                    extra=(("Extra/x.xml", payload),))
                valid, diagnostics = self.summary(self.validate(name, digest))
                self.assertNotIn("ODF_REFERENCE_MISSING",
                                 [d[0] for d in diagnostics], diagnostics)
                self.assertIs(valid, True,
                              f"具名排除：跳過且不影響判定：{diagnostics}")

    # --- T4-e2e：ADR-0058 的 provenance 鍵現在端對端可行使（M7）----

    def test_t4_e2e_百分號目錄的前綴段不解碼(self):
        """ADR-0058 §5.2 `T4` 當時被限定在 unit 層，**理由是掃描域凍結**。

        ADR-0059 解除了那個前提：`d%x/sub.xml` 現在會被掃。
        前綴段 `d%x` 是 Zip 檔名記法（不解碼），href 段解碼一次
        ⇒ 目標為 `d%x/img.png`。整路徑解碼會使本鍵失敗。
        """
        sub = sub_document(draw_image("img.png"))
        present = build(
            self.workspace / "t4-present.odt",
            manifest_inject=(file_entry("d%x/sub.xml", "text/xml")
                             + file_entry("d%x/img.png", "image/png")),
            extra=(("d%x/sub.xml", sub),
                   ("d%x/img.png", bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32)))
        valid, diagnostics = self.summary(self.validate("t4-present.odt", present))
        self.assertNotIn("ODF_REFERENCE_MISSING", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

        absent = build(
            self.workspace / "t4-absent.odt",
            manifest_inject=file_entry("d%x/sub.xml", "text/xml"),
            extra=(("d%x/sub.xml", sub),))
        valid, diagnostics = self.summary(self.validate("t4-absent.odt", absent))
        self.assertIn(
            ("ODF_REFERENCE_MISSING", "ODF_PACKAGE_REFERENCE_MISSING", "d%x/sub.xml", "error"),
            diagnostics,
            f"`part` 須為 entry 名，且以 part 目錄為基底解析：{diagnostics}")

    # --- S4：ADR-0031 的回歸鍵（§3.5）-----------------------------

    def test_s4_萬個entry的封裝不因放寬而逾時(self):
        """**回歸鍵。** 第一版實作逐 entry 呼叫 `read_entry()`（每次重建
        `ZipArchive` ⇒ 解析整份 central directory）⇒ **O(N²)**，
        使這份 10,000 entry 的文件撞穿 60 秒 deadline，
        由 `valid` 變成 `ODF_VALIDATION_RESOURCE_LIMIT` tool failure。
        """
        target = self.workspace / "large.ods"
        target.write_bytes(LARGE.read_bytes())
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        started = time.monotonic()
        valid, diagnostics = self.summary(self.validate("large.ods", digest))
        elapsed = time.monotonic() - started
        self.assertIs(valid, True, f"耗時 {elapsed:.1f}s，diagnostics={diagnostics}")
        # 門檻 20 秒：本鍵分辨的兩個政權是 **0.5 秒**（正確實作）與 **>60 秒**
        # （O(N²)），20 在其間任何位置都有判別力，且容納 debug build 與機器抖動。
        # `CORPUS-LARGE` 恰為 `max_entries` 上限（10,000）⇒ 本鍵界定的是
        # **最壞可受理 entry 數**。**不要把它調鬆**——調鬆等於放掉判別力。
        self.assertLess(elapsed, 20.0, "10,000 entry 的封裝不得逼近 60 秒 deadline")


if __name__ == "__main__":
    unittest.main()
