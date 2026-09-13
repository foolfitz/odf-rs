use crate::diagnostic::PackageError;
use crate::inspect_package;
use crate::limits::{ExecutionControl, ResourceLimits};
use crate::validation_diagnostic::{
    FilteredForeign, PackageValidationReport, ValidatedPart, ValidationCategory, ValidationCode,
    ValidationDiagnostic, ValidationProfile, ValidationResponse, ValidationSeverity,
    sort_diagnostics,
};
use crate::xml::preflight_xml_with_limits;
use odf_relaxng::{
    DiagnosticCategory as AdapterCategory, DiagnosticCode as AdapterCode, OdfVersion,
    SCHEMA_LOCK_REVISION, SchemaCatalog, ValidationDiagnostic as AdapterDiagnostic, XmlPart,
};
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use zip::ZipArchive;

const OFFICE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const MANIFEST_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const XLINK_NS: &[u8] = b"http://www.w3.org/1999/xlink";
const ANIM_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:animation:1.0";
const CHART_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:chart:1.0";
const DB_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:database:1.0";
const DRAW_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
const FORM_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:form:1.0";
const META_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:meta:1.0";
const PRESENTATION_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";
const SCRIPT_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:script:1.0";
const STYLE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const SVG_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0";
const TABLE_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const TEXT_NS: &[u8] = b"urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const REGISTERED_ALIEN_NAMESPACE: &str = "urn:oxodf:phase0:alien:1";
/// **`STANDARD_PARTS` 同時承載六個彼此獨立的域，且它們沒有理由永遠相等。**
///
/// 這個常數是本檔最容易被誤動的東西：把它改大會**同時**放寬多個域，
/// 而其中三個域對非標準 entry 的處置**根本不成立**。實測：naive 放寬會使
/// `manifest.rdf` 在版本宣告面誤發 `ODF_VERSION_UNSUPPORTED`（error）——
/// 80/106 fixture 含它，其中 **43 份現行 `valid` 會翻成 invalid，
/// 另 37 份（本來就 invalid）新增一則 error 診斷**。
/// （初版寫「89 份現行 valid」，把「含 `manifest.rdf`」當成了「現行 valid」，
/// 並悄悄併入 repo 內查不到的 real-world corpus；獨立覆核 M2 查出，本方逐份複驗。）
///
/// 下面的 `PARTS_FOR_*` 是**同一份清單的具名別名**。拆分的目的是讓
/// 「哪一個域被放寬」成為一次只能動一個的決定，而不是改一個常數就七個一起動。
///
/// | 域 | 別名 | 現行 |
/// | --- | --- | --- |
/// | part 讀取 | [`PARTS_FOR_READING`] | 五個標準 part |
/// | well-formedness 診斷 | [`PARTS_FOR_WELL_FORMEDNESS`] | 同上 |
/// | alien namespace 偵測 | [`PARTS_FOR_ALIEN_NAMESPACE`] | 同上 |
/// | `office:version` 宣告 | [`PARTS_FOR_VERSION_DECLARATION`] | 同上 |
/// | schema 驗證 | [`PARTS_FOR_SCHEMA_VALIDATION`] | 同上 |
/// | ADR-0031 預算度量（消費端在 `package_update.rs`） | [`PARTS_FOR_VERDICT_BUDGET`] | 同上 |
///
/// **`xlink` 參照掃描（域 5）已於 ADR-0059 放寬並自本表移出**——
/// 它的來源域由 `reference_scan_entries()` 決定，不再是這個常數。
/// 六個尚未放寬的域由測試 `未放寬的掃描域逐項相等` 釘住彼此相等。
pub(crate) const STANDARD_PARTS: [(XmlPart, &str); 5] = [
    (XmlPart::Content, "content.xml"),
    (XmlPart::Styles, "styles.xml"),
    (XmlPart::Manifest, "META-INF/manifest.xml"),
    (XmlPart::Meta, "meta.xml"),
    (XmlPart::Settings, "settings.xml"),
];

/// 某個 part 是否落在指定的域內。
///
/// 六個域現值相同，故本函式現行對任一域皆回 `true`。它存在的意義是**型別層的
/// 提醒**：每一個消費點都必須指名它用的是哪個域，而不是共用一個常數。
fn in_domain(domain: [(XmlPart, &str); 5], part: XmlPart) -> bool {
    domain.iter().any(|(candidate, _)| *candidate == part)
}

/// 域 1：讀取哪些 entry 的 bytes 進 `part_bytes`。
pub(crate) const PARTS_FOR_READING: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// 域 2：對哪些 part 發 well-formedness 診斷（`ODF_XML_MALFORMED`）。
pub(crate) const PARTS_FOR_WELL_FORMEDNESS: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// 域 3：在哪些 part 上偵測 ADR-0038 的 alien namespace。
pub(crate) const PARTS_FOR_ALIEN_NAMESPACE: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// 域 4：自哪些 part 讀 `office:version` 宣告（ADR-0090 §2.3：缺席之 part 不產生宣告、
/// 不發診斷；宣告值不受理仍發 `ODF_VERSION_UNSUPPORTED`，多值仍發 `ODF_VERSION_CONFLICT`）。
///
/// **這個域仍不放寬**：ADR-0090 前非標準 entry（`manifest.rdf`、`Thumbnails/*`、
/// `Configurations2/**`）沒有 `office:version`，放寬後每一份都會發
/// `ODF_VERSION_UNSUPPORTED`；ADR-0090 後缺席不再發診斷，但域的放寬是另一個決定。
pub(crate) const PARTS_FOR_VERSION_DECLARATION: [(XmlPart, &str); 5] = STANDARD_PARTS;

// 域 5（`xlink:href` 掃描）**已於 ADR-0059 放寬**，故此處沒有常數別名：
// 來源域改為「封裝中每一個內容為 well-formed XML 的 ZIP entry」，
// 由 `reference_scan_entries()` 決定。見 `spec/06` §8.2。

/// 域 6：對哪些 part 跑 RelaxNG schema 驗證。
///
/// `spec/06` §2 pipeline 第 5 點已把「五個標準 part」寫進規格，
/// 放寬它的變更控制重量與域 5 不同。
pub(crate) const PARTS_FOR_SCHEMA_VALIDATION: [(XmlPart, &str); 5] = STANDARD_PARTS;

/// 域 7（core 外）：ADR-0031 §2.1 的預算度量計哪些 entry 的未壓縮 bytes。
///
/// 放寬任一驗證域都會放大這個度量，而 ADR-0031 的 512 KiB 門檻是對**當時的**
/// 度量定義校準的——兩者必須同批評估。
pub(crate) const PARTS_FOR_VERDICT_BUDGET: [(XmlPart, &str); 5] = STANDARD_PARTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum XlinkActuate {
    OnLoad,
    OnRequest,
    Undeclared,
}

/// ADR-0041 §6.1.1：由三份鎖定 document schema 導出的單一元素層分類表。
///
/// 三版逐項相等的前提由測試重新導出並以雙向集合相等釘住；runtime 不解析 schema。
const XLINK_ELEMENT_CLASSIFICATIONS: &[(&[u8], &[u8], XlinkActuate)] = &[
    (DRAW_NS, b"applet", XlinkActuate::OnLoad),
    (DRAW_NS, b"fill-image", XlinkActuate::OnLoad),
    (DRAW_NS, b"floating-frame", XlinkActuate::OnLoad),
    (DRAW_NS, b"image", XlinkActuate::OnLoad),
    (DRAW_NS, b"object", XlinkActuate::OnLoad),
    (DRAW_NS, b"object-ole", XlinkActuate::OnLoad),
    (DRAW_NS, b"plugin", XlinkActuate::OnLoad),
    (META_NS, b"auto-reload", XlinkActuate::OnLoad),
    (STYLE_NS, b"background-image", XlinkActuate::OnLoad),
    (TEXT_NS, b"list-level-style-image", XlinkActuate::OnLoad),
    (DB_NS, b"component", XlinkActuate::OnRequest),
    (DB_NS, b"connection-resource", XlinkActuate::OnRequest),
    (DRAW_NS, b"a", XlinkActuate::OnRequest),
    (FORM_NS, b"form", XlinkActuate::OnRequest),
    (META_NS, b"template", XlinkActuate::OnRequest),
    (PRESENTATION_NS, b"event-listener", XlinkActuate::OnRequest),
    (PRESENTATION_NS, b"sound", XlinkActuate::OnRequest),
    (SCRIPT_NS, b"event-listener", XlinkActuate::OnRequest),
    (SVG_NS, b"definition-src", XlinkActuate::OnRequest),
    (SVG_NS, b"font-face-uri", XlinkActuate::OnRequest),
    (TABLE_NS, b"cell-range-source", XlinkActuate::OnRequest),
    (TABLE_NS, b"table-source", XlinkActuate::OnRequest),
    (TEXT_NS, b"a", XlinkActuate::OnRequest),
    (ANIM_NS, b"audio", XlinkActuate::Undeclared),
    (CHART_NS, b"chart", XlinkActuate::Undeclared),
    (CHART_NS, b"symbol-image", XlinkActuate::Undeclared),
    (DB_NS, b"file-based-database", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-circle", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-polygon", XlinkActuate::Undeclared),
    (DRAW_NS, b"area-rectangle", XlinkActuate::Undeclared),
    (FORM_NS, b"button", XlinkActuate::Undeclared),
    (FORM_NS, b"connection-resource", XlinkActuate::Undeclared),
    (FORM_NS, b"image", XlinkActuate::Undeclared),
    (
        TEXT_NS,
        b"alphabetical-index-auto-mark-file",
        XlinkActuate::Undeclared,
    ),
    (TEXT_NS, b"script", XlinkActuate::Undeclared),
    (TEXT_NS, b"section-source", XlinkActuate::Undeclared),
];

/// `cause` 詞彙（ADR-0043 §6.2、§8.4）。bare token，符合 ADR-0035 §2.5.1 文法。
const PATH_INVALID_CAUSE: &str = "ODF_REFERENCE_PATH_INVALID";
/// 套件未含 `content.xml` 與 `styles.xml` 之任一（ADR-0044 §6.1）。
const DOCUMENT_PARTS_ABSENT_CAUSE: &str = "ODF_DOCUMENT_PARTS_ABSENT";
/// 明列參照指向套件內不存在的 entry（ADR-0044 §6.2）。
const PACKAGE_REFERENCE_MISSING_CAUSE: &str = "ODF_PACKAGE_REFERENCE_MISSING";
/// 目標由文件自身位置決定——文件單獨搬移後**必斷**。
const RELATIVE_EXTERNAL_CAUSE: &str = "ODF_REFERENCE_RELATIVE_EXTERNAL";
/// 目標與文件位置無關（含 `file:///…`，故不可讀成「需要網路」）。
const ABSOLUTE_EXTERNAL_CAUSE: &str = "ODF_REFERENCE_ABSOLUTE_EXTERNAL";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageReferenceError {
    EscapesRoot,
    AbsolutePath,
    InvalidCharacter,
    ColonInComponent,
    /// ADR-0058 §3.3：IRI 段的百分號序列不合法，或解碼出 delimiter／NUL／非 UTF-8。
    ///
    /// **不鑄新公開碼**——與 `InvalidCharacter` 同落 `ODF_REFERENCE_PATH_INVALID`。
    /// 裸 `%` 不符 `pct-encoded = "%" HEXDIG HEXDIG`，故不是合法 IRI；
    /// RFC 3987 §3.1 明文 `%` **MUST NOT** 被寬容前處理（對照：空白 **MAY**）。
    PercentEncodingInvalid,
}

/// ADR-0058 §3.5：`Ok` 側的三個「零 diagnostic」情形在**規範上不同**，逐一具名。
///
/// 舊實作把三者併成 `Ok(None)`，使「哪一條規則讓它零 diagnostic」不可稽核；
/// 而其中 `SelfDirectory` 在**非根 part** 上根本到不了 `None`，被誤判為 dangling
/// （ADR-0058 §3.5 的行為翻轉）。
///
/// **歸類以解析結果界定，不以字面形界定**：`.` 寫在根 part 上依 §3.7 步驟 8＋11
/// 解到空 buffer ＝ package root，故歸 `PackageRoot` 而非 `SelfDirectory`。
#[derive(Debug, PartialEq, Eq)]
enum PackageReferenceTarget {
    /// §3.7 步驟 4：relative-part 為 path-empty ⇒ same-document reference
    /// （RFC 3986 §4.4）。目標是含該參照的文件自身，存在性由構造保證。
    SameDocument,
    /// §3.7 步驟 12：「An empty buffer denotes the package root」。
    PackageRoot,
    /// 解析結果＝含該參照的 part 自身所在目錄。該目錄必然存在（part 就在裡面），
    /// 故不查 archive。
    SelfDirectory,
    /// §3.7 步驟 12：「a **file or directory** name within the package」。
    Target(String),
}

pub use odf_relaxng::OdfVersion as ValidationOdfVersion;

/// ADR-0090 §2.1 R-1：路由部序（E1 `ODFPackageValidator.getVersion` 逐字：
/// `meta.xml`、`settings.xml`、`content.xml` 之第一個存在者）。
/// `styles.xml` 不在部序內；其存在與否對路由無影響。
const VERSION_ROUTING_PARTS: [(XmlPart, &str); 3] = [
    (XmlPart::Meta, "meta.xml"),
    (XmlPart::Settings, "settings.xml"),
    (XmlPart::Content, "content.xml"),
];

/// ADR-0090 §2.1 R-2／R-6：三個 part 皆不存在、所取 part 無相符元素、無 `office:version`
/// 屬性、或解析在第一個相符元素完成前失敗時的路由值（E3 `null ⇒ V1_1`）。
const VERSION_ROUTING_DEFAULT: OdfVersion = OdfVersion::V1_1;

/// E2 `VersionHandler` 比對的 local name（`equalsIgnoreCase`）。
const OFFICE_DOCUMENT_LOCAL_NAMES: [&[u8]; 4] = [
    b"document-meta",
    b"document-settings",
    b"document-content",
    b"document-styles",
];

/// ADR-0090 §2.1 R-1–R-3、R-6 對一份封裝的路由結果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum RoutedVersion {
    Version(OdfVersion),
    /// R-3：所取 part 之宣告值不逐字等於受理集合任一成員（含空字串、含前後空白者、
    /// `1.0`、`1.5`）。**不**跟進 odfvalidator 的「不認得 ⇒ 1.1」（ADR-0090 §2.6 第 1 項）。
    Unsupported { part: XmlPart },
}

/// R-1–R-3、R-6：對「以 [`XmlPart`] 查 bytes」的封裝視圖套路由規則。
///
/// `part_bytes` 對不存在的 part 回 `None`。所取 part 的 bytes 直接交給
/// [`first_office_document_version`]——它自己承擔 R-6 的邊界（解析失敗於第一個相符元素
/// 完成前 ⇒ 無宣告 ⇒ 1.1；之後才失敗 ⇒ 已取到的宣告仍算）。
fn route_version<'a>(part_bytes: impl Fn(XmlPart) -> Option<&'a [u8]>) -> RoutedVersion {
    let routed = VERSION_ROUTING_PARTS
        .iter()
        .find_map(|(part, _)| part_bytes(*part).map(|bytes| (*part, bytes)));
    let Some((part, bytes)) = routed else {
        return RoutedVersion::Version(VERSION_ROUTING_DEFAULT);
    };
    match first_office_document_version(bytes) {
        None => RoutedVersion::Version(VERSION_ROUTING_DEFAULT),
        Some(value) => match parse_version(&value) {
            Some(version) => RoutedVersion::Version(version),
            None => RoutedVersion::Unsupported { part },
        },
    }
}

/// 對一個 part 的 bytes 套 E2 `VersionHandler`：任何深度**第一個**落在 office 命名空間、
/// local name（ASCII 不分大小寫）為 `document-meta`／`document-settings`／`document-content`／
/// `document-styles` 之一的 start element，取其 `office:version` 並停止。
///
/// 回 `None` ＝ 該元素不存在、該元素無此屬性、或解析在它完成前失敗（R-2／R-6 ⇒ 1.1）；
/// 回 `Some(value)` ＝ 取到的字面值（XML 屬性值正規化後，不 trim），尚未經 R-3 裁決。
/// 第一個相符元素之後的 malformed **不**改變已取到的宣告（E1 之實際邊界，ADR-0090 R-6）。
fn first_office_document_version(bytes: &[u8]) -> Option<String> {
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    loop {
        let (namespace, event) = reader.read_resolved_event_into(&mut buffer).ok()?;
        let outcome = match event {
            Event::Eof => return None,
            Event::Start(start) | Event::Empty(start) => {
                let in_office = matches!(namespace, ResolveResult::Bound(Namespace(value)) if value == OFFICE_NS);
                let local = start.local_name();
                let is_document = OFFICE_DOCUMENT_LOCAL_NAMES
                    .iter()
                    .any(|name| local.as_ref().eq_ignore_ascii_case(name));
                if in_office && is_document {
                    Some(version_attribute(&reader, &start, OFFICE_NS))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(found) = outcome {
            return found;
        }
        buffer.clear();
    }
}

/// `META-INF/manifest.xml` 的宣告：根元素之 `manifest:version`（ADR-0090 §2.3 不改此面）。
fn manifest_root_version(bytes: &[u8]) -> Option<String> {
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    loop {
        let (_, event) = reader.read_resolved_event_into(&mut buffer).ok()?;
        match event {
            Event::Start(start) | Event::Empty(start) => {
                return version_attribute(&reader, &start, MANIFEST_NS);
            }
            Event::Eof => return None,
            _ => buffer.clear(),
        }
    }
}

/// 在一個 start element 上找 `{namespace}version` 屬性；屬性解析失敗視同解析失敗（`None`）。
fn version_attribute(
    reader: &NsReader<&[u8]>,
    start: &quick_xml::events::BytesStart<'_>,
    namespace: &[u8],
) -> Option<String> {
    for attribute in start.attributes() {
        let attribute = attribute.ok()?;
        let (resolved, local) = reader.resolver().resolve_attribute(attribute.key);
        if matches!(resolved, ResolveResult::Bound(Namespace(value)) if value == namespace)
            && local.as_ref() == b"version"
        {
            return attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|value| value.into_owned());
        }
    }
    None
}

/// 域 4 用：一個 part 的版本宣告（manifest 走根元素 `manifest:version`，其餘走 E2 規則）。
fn part_version_declaration(bytes: &[u8], part: XmlPart) -> Option<String> {
    if part == XmlPart::Manifest {
        manifest_root_version(bytes)
    } else {
        first_office_document_version(bytes)
    }
}

/// preflight 的失敗碼中，哪些是 **well-formedness** 類——ADR-0090 R-6 把這一類交給
/// [`first_office_document_version`] 的邊界裁決；其餘（DTD、非 UTF-8、外部參照、
/// 深度／屬性上限、資源邊界）維持現行拒絕。
fn is_well_formedness_code(code: &str) -> bool {
    matches!(code, "XML_MALFORMED" | "XML_ILLEGAL_QNAME")
}

/// ADR-0090 §2.1：依 R-1 部序取 `meta.xml`、`settings.xml`、`content.xml` 之第一個存在者，
/// 以 E2 規則取其 `office:version`；缺席／無相符元素／提前 malformed ⇒ `1.1`（R-2／R-6）；
/// 值不受理 ⇒ `ODF_VERSION_UNSUPPORTED`（R-3）。供 `inspect`／`project`／`repair` 使用。
///
/// R-4：所取 part 之外的宣告不參與路由；跨 part 版本矛盾只能由 [`validate_package`] 裁決，
/// 本函式不得被引用為完整 version gate。所取 part 的 well-formedness 失敗不在此回報
/// （由 `validate` 之域 2 回報）；DTD、非 UTF-8 與資源邊界的拒絕維持現行。
pub fn detect_content_odf_version<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<String, PackageError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let archive =
        ZipArchive::new(&mut *reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let names = archive
        .file_names()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    drop(archive);

    let Some((part, name)) = VERSION_ROUTING_PARTS
        .iter()
        .find(|(_, name)| names.contains(*name))
    else {
        return Ok(VERSION_ROUTING_DEFAULT.as_str().to_owned());
    };
    let bytes = read_entry(reader, name, limits, control)?;
    match preflight_xml_with_limits(&bytes, control, limits) {
        Ok(_) => {}
        Err(error) if is_well_formedness_code(&error.diagnostic().code) => {}
        Err(error) => return Err(error),
    }
    match route_version(|candidate| (candidate == *part).then_some(bytes.as_slice())) {
        RoutedVersion::Version(version) => Ok(version.as_str().to_owned()),
        RoutedVersion::Unsupported { .. } => Err(PackageError::code("ODF_VERSION_UNSUPPORTED")),
    }
}

/// 對已由可信workspace開啟的ODF source執行Phase 3只讀validation。
///
/// `repository_root`是Host設定，不是request欄位；schema仍只能由固定lock解析。
pub fn validate_package<R: Read + Seek>(
    reader: &mut R,
    repository_root: &Path,
    profile: ValidationProfile,
    expected_version: Option<OdfVersion>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> ValidationResponse {
    let inspection = match inspect_package(reader, limits, control) {
        Ok(report) => report,
        Err(error) => return inspection_failure(reader, error, profile, limits, control),
    };

    let archive_names = inspection
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<BTreeSet<_>>();
    let manifest_types = inspection
        .manifest
        .file_entries
        .iter()
        .map(|entry| (entry.full_path.clone(), entry.media_type.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut diagnostics = Vec::new();

    check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
    if let Err(error) =
        check_image_media_types(reader, &manifest_types, limits, control, &mut diagnostics)
    {
        return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
    }

    // 域 1（`PARTS_FOR_READING`）：只有被讀進來的 entry 才可能進入後面五個域。
    let mut part_bytes = BTreeMap::new();
    for (part, name) in PARTS_FOR_READING {
        if !archive_names.contains(name) {
            continue;
        }
        match read_entry(reader, name, limits, control) {
            Ok(bytes) => {
                part_bytes.insert(part, bytes);
            }
            Err(error) => {
                return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
            }
        }
    }

    let mut well_formed = BTreeSet::new();
    let mut declared_versions = Vec::new();
    let mut alien_namespace_seen = false;
    for (part, bytes) in &part_bytes {
        // 域 2（`PARTS_FOR_WELL_FORMEDNESS`）。域 1 已先過濾，故本判斷現行恆真；
        // 寫出來是為了讓「放寬讀取域但**不**放寬診斷域」成為可表達的一步。
        if !in_domain(PARTS_FOR_WELL_FORMEDNESS, *part) {
            continue;
        }
        match preflight_xml_with_limits(bytes, control, limits) {
            Ok(_) => {
                well_formed.insert(*part);
                match std::str::from_utf8(bytes) {
                    Ok(xml) => {
                        // 域 3（`PARTS_FOR_ALIEN_NAMESPACE`）。
                        if in_domain(PARTS_FOR_ALIEN_NAMESPACE, *part) {
                            alien_namespace_seen |= xml.contains(REGISTERED_ALIEN_NAMESPACE);
                        }
                        // 域 4（`PARTS_FOR_VERSION_DECLARATION`）：ADR-0090 §2.3——
                        // 缺席之 part 不產生宣告、不發診斷；well-formedness 已由上面的
                        // preflight 裁決，故此處只收宣告。
                        if !in_domain(PARTS_FOR_VERSION_DECLARATION, *part) {
                            continue;
                        }
                        if let Some(version) = part_version_declaration(bytes, *part) {
                            declared_versions.push((part.as_str().to_owned(), version));
                        }
                    }
                    Err(_) => diagnostics.push(ValidationDiagnostic::new(
                        ValidationCode::OdfXmlMalformed,
                        ValidationCategory::Xml,
                        Some(part.as_str()),
                    )),
                }
            }
            Err(error) => {
                let diagnostic = package_error_diagnostic(error);
                if is_tool_failure_code(diagnostic.code) {
                    return ValidationResponse::tool_failure(vec![diagnostic]);
                }
                diagnostics.push(diagnostic_with_part(diagnostic, part.as_str()));
            }
        }
    }

    // ADR-0090 §2.1 R-5／§2.3：schema 選用之版本＝路由所得，不是宣告集合的交集。
    // 域 1 已把每一個存在的標準 part 讀進 `part_bytes`，故「存在」與「可查」同義。
    let routed_version = route_version(|part| part_bytes.get(&part).map(Vec::as_slice));
    let selected_version = select_version(
        &declared_versions,
        routed_version,
        expected_version,
        &mut diagnostics,
    );
    // 域 5（ADR-0059）：來源域是「封裝中每一個內容為 well-formed XML 的 ZIP entry」，
    // **不是**五個標準 part。子文件（如 `Object 1/content.xml`）的懸空 `onLoad` 參照
    // 舊實作掃不到，使整份文件被判 `valid`——那不是少一則 warning，是翻 verdict。
    //
    // **域 1–4、6 不受此放寬影響**：它們仍只走 `part_bytes`（五個標準 part）。
    // 這個解耦是刻意的——`manifest.rdf` 一旦進入域 4 就會發
    // `ODF_VERSION_UNSUPPORTED`，實測會使約 89 份現行 valid 文件整批翻面。
    match reference_scan_entries(reader, &inspection, &part_bytes, limits, control) {
        Ok(entries) => {
            for (name, bytes) in &entries {
                if let Ok(xml) = std::str::from_utf8(bytes) {
                    check_xlink_references(xml, name, &archive_names, &mut diagnostics);
                }
            }
        }
        Err(error) => {
            return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
        }
    }

    let mut validated_parts = Vec::new();
    let mut schema_valid = true;
    // ADR-0038 §2.4：非 extended profile 下維持零值，一律存在。
    let mut filtered_foreign = FilteredForeign::default();
    if let Some(version) = selected_version {
        let catalog =
            match adapter_action(|| SchemaCatalog::load_from_repository_root(repository_root)) {
                Ok(catalog) => catalog,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        let document_schema =
            match adapter_action(|| catalog.compile(version, odf_relaxng::SchemaRole::Document)) {
                Ok(schema) => schema,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        let manifest_schema =
            match adapter_action(|| catalog.compile(version, odf_relaxng::SchemaRole::Manifest)) {
                Ok(schema) => schema,
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            };
        // 域 6（`PARTS_FOR_SCHEMA_VALIDATION`）：`spec/06` §2 pipeline 第 5 點已入規格。
        for (part, _) in PARTS_FOR_SCHEMA_VALIDATION {
            let Some(bytes) = part_bytes.get(&part) else {
                continue;
            };
            if !well_formed.contains(&part) {
                schema_valid = false;
                continue;
            }
            let Ok(xml) = std::str::from_utf8(bytes) else {
                schema_valid = false;
                continue;
            };
            let schema = if part == XmlPart::Manifest {
                &manifest_schema
            } else {
                &document_schema
            };
            if let Err(error) = control.check() {
                return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
            }
            // ADR-0038 §2.2：**先濾後驗**，且只在 extended profile 下發生。
            // §2.8 末項：`META-INF/manifest.xml` 不適用——它以 manifest schema
            // 驗證，其詞彙不是 document 詞彙。
            let filtered;
            let xml = if profile.filters_foreign_content() && part != XmlPart::Manifest {
                match crate::foreign_content::filter_foreign_content(xml, control) {
                    Ok(outcome) => {
                        filtered_foreign.merge(outcome.counts);
                        match outcome.xml {
                            // §2.2.1 末段：什麼都沒濾就用原字串，
                            // 使序列化來回不會成為判定差異的來源。
                            None => xml,
                            Some(text) => {
                                filtered = text;
                                filtered.as_str()
                            }
                        }
                    }
                    Err(error) => {
                        return ValidationResponse::tool_failure(vec![package_error_diagnostic(
                            error,
                        )]);
                    }
                }
            } else {
                xml
            };
            match adapter_action(|| schema.validate(part, xml)) {
                Ok(report) => {
                    if let Err(error) = control.check() {
                        return ValidationResponse::tool_failure(vec![package_error_diagnostic(
                            error,
                        )]);
                    }
                    schema_valid &= report.schema_valid;
                    diagnostics.extend(report.diagnostics.into_iter().map(adapter_diagnostic));
                    validated_parts.push(ValidatedPart {
                        part: report.part,
                        schema_asset_id: report.schema_asset_id,
                        schema_valid: report.schema_valid,
                    });
                }
                Err(diagnostic) => return ValidationResponse::tool_failure(vec![diagnostic]),
            }
        }
    } else {
        schema_valid = false;
    }

    validated_parts.sort_by(|left, right| left.part.cmp(&right.part));
    sort_diagnostics(&mut diagnostics);
    let has_error = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == ValidationSeverity::Error);
    let preservation_assertions_passed = match profile {
        // ADR-0038：`extended-odf` 不做 preservation 斷言——它改變的是
        // 「合規依哪個一致性類別判定」，不是保留性。
        ValidationProfile::StrictOdf | ValidationProfile::ExtendedOdf => None,
        ValidationProfile::PreservationLab if alien_namespace_seen => Some(true),
        ValidationProfile::PreservationLab => None,
    };
    ValidationResponse::completed(PackageValidationReport {
        profile,
        valid: schema_valid && !has_error,
        schema_valid,
        preservation_assertions_passed,
        odf_version: selected_version
            .map(OdfVersion::as_str)
            .unwrap_or("")
            .to_owned(),
        package_media_type: inspection.package_media_type,
        source_sha256: inspection.source_sha256,
        schema_lock_revision: SCHEMA_LOCK_REVISION.to_owned(),
        validated_parts,
        filtered_foreign,
        diagnostics,
    })
}

fn inspection_failure<R: Read + Seek>(
    reader: &mut R,
    error: PackageError,
    profile: ValidationProfile,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> ValidationResponse {
    let diagnostic = package_error_diagnostic(error);
    if is_tool_failure_code(diagnostic.code) {
        return ValidationResponse::tool_failure(vec![diagnostic]);
    }
    let source_sha256 = match hash_source(reader, limits, control) {
        Ok(value) => value,
        Err(error) => {
            return ValidationResponse::tool_failure(vec![package_error_diagnostic(error)]);
        }
    };
    ValidationResponse::completed(PackageValidationReport {
        profile,
        valid: false,
        schema_valid: false,
        preservation_assertions_passed: None,
        odf_version: String::new(),
        package_media_type: String::new(),
        source_sha256,
        schema_lock_revision: SCHEMA_LOCK_REVISION.to_owned(),
        validated_parts: Vec::new(),
        filtered_foreign: FilteredForeign::default(),
        diagnostics: vec![diagnostic],
    })
}

/// ADR-0090 §2.3：宣告面的診斷（不受理值 ⇒ `ODF_VERSION_UNSUPPORTED`、多個受理值 ⇒
/// `ODF_VERSION_CONFLICT`、與 `expected` 不同 ⇒ `ODF_VERSION_CONFLICT`）維持；
/// 任一診斷發出即不選 schema（`None`），否則選用**路由值**（R-5），不是宣告集合的唯一值。
fn select_version(
    declarations: &[(String, String)],
    routed: RoutedVersion,
    expected: Option<OdfVersion>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) -> Option<OdfVersion> {
    let mut supported = BTreeSet::new();
    let mut unsupported = false;
    for (part, value) in declarations {
        match parse_version(value) {
            Some(version) => {
                supported.insert(version);
            }
            None => {
                unsupported = true;
                diagnostics.push(ValidationDiagnostic::new(
                    ValidationCode::OdfVersionUnsupported,
                    ValidationCategory::Version,
                    Some(part),
                ));
            }
        }
    }
    let selected = match routed {
        RoutedVersion::Version(version) => version,
        RoutedVersion::Unsupported { part } => {
            // 所取 part 非 well-formed（域 2 已回報）但其宣告已於第一個相符元素取到且不受理
            // （R-6 ＋ R-3）：宣告迴圈未收錄它，此處補發；well-formed 時宣告迴圈已發過。
            if !declarations.iter().any(|(name, _)| name == part.as_str()) {
                diagnostics.push(ValidationDiagnostic::new(
                    ValidationCode::OdfVersionUnsupported,
                    ValidationCategory::Version,
                    Some(part.as_str()),
                ));
            }
            return None;
        }
    };
    if unsupported {
        return None;
    }
    if supported.len() > 1 {
        diagnostics.push(ValidationDiagnostic::new(
            ValidationCode::OdfVersionConflict,
            ValidationCategory::Version,
            None::<String>,
        ));
        return None;
    }
    if expected.is_some_and(|value| value != selected) {
        diagnostics.push(ValidationDiagnostic::new(
            ValidationCode::OdfVersionConflict,
            ValidationCategory::Version,
            None::<String>,
        ));
        None
    } else {
        Some(selected)
    }
}

/// ADR-0090 §2.1 R-3：受理集合＝ [`OdfVersion::ALL`]（單一真值源，§2.2），逐字比對、不 trim。
fn parse_version(value: &str) -> Option<OdfVersion> {
    OdfVersion::ALL
        .iter()
        .copied()
        .find(|version| version.as_str() == value)
}

fn check_required_parts(
    archive_names: &BTreeSet<String>,
    manifest_types: &BTreeMap<String, String>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) {
    if !archive_names.contains("content.xml") && !archive_names.contains("styles.xml") {
        diagnostics.push(
            ValidationDiagnostic::new(
                ValidationCode::OdfPackageInvalid,
                ValidationCategory::Package,
                None::<String>,
            )
            .cause(Some(DOCUMENT_PARTS_ABSENT_CAUSE)),
        );
    }
    for part in ["content.xml", "styles.xml"] {
        if !archive_names.contains(part) {
            continue;
        }
        if manifest_types.get(part).map(String::as_str) != Some("text/xml") {
            diagnostics.push(
                ValidationDiagnostic::new(
                    ValidationCode::OdfPackageInvalid,
                    ValidationCategory::Package,
                    Some(part),
                )
                .cause(Some("ODF_XML_STREAM_MEDIA_TYPE_INVALID")),
            );
        }
    }
}

/// ADR-0059：域 5（`xlink:href` 掃描）的來源域。
///
/// **「封裝中每一個內容為 well-formed XML 的 ZIP entry」**——與
/// `EXP-P7-019-R02/reimpl/RULES.md` §1.1 同構（該同構是刻意的：`EXP-P7-021`
/// 的差分以那份重實作為 oracle，兩側掃描域若不同構，量到的會是域的差異）。
///
/// **依內容嗅探，不依副檔名**：副檔名不是 ODF 的規範概念，而 `manifest.rdf`
/// 這種「非 `.xml` 但為 XML」的 entry 在真實文件裡就存在（實測：80/106 fixture
/// 與 LibreOffice 26.2 新存文件皆有）。
///
/// **域的真實界線比「well-formed XML」窄，五類排除已具名登錄**（ADR-0059 §2.3.1）：
/// 本函式的實際判準是「64 byte head 嗅探通過**且** `preflight_xml_with_limits()`
/// 接受」，而後者另拒 (1) 非 UTF-8 的 bytes 或宣告（`XML_ENCODING_UNSUPPORTED`）、
/// (2) DOCTYPE（`XML_DTD_FORBIDDEN`）、(3) 深度 > 256、(4) 單元素屬性 > 1024、
/// (5) 名稱 > 1024 bytes。嗅探另要求 `<` 出現在（UTF-8 BOM 後）**前 64 bytes** 內。
/// 這五類（＋前導空白過長）在對側重實作的域內、在本實作的域外——
/// **獨立覆核 M1 以五個探針證偽了初稿的「同構」宣稱**，本方複現：
/// 五類各塞一個懸空 `onLoad` 參照，本實作皆回 `valid: true` 零診斷。
/// ⇒ 它們是與 §2.3 同格的**具名 fail-open 界限**，且必須在 `EXP-P7-021`
/// 預先登錄為**預期分歧類**，否則差分會把域差誤計為判定差。
///
/// **非 well-formed 的非標準 entry：跳過、不發診斷**——這是 ADR-0059 §2.3
/// 登錄的**具名 fail-open 界限**。對它們發 `ODF_XML_MALFORMED` 等於連帶放寬
/// 域 2（well-formedness 診斷面），那是另一個域、須另一份 ADR。
/// 三個母體上這條路徑零見證，故界限只能以合成 fixture 釘住。
///
/// 標準 part 直接沿用已讀入的 `part_bytes`（避免重讀），其 well-formedness
/// 已由域 2 判定；非標準 entry 則現讀現嗅。
fn reference_scan_entries<R: Read + Seek>(
    reader: &mut R,
    inspection: &crate::InspectReport,
    part_bytes: &BTreeMap<XmlPart, Vec<u8>>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<(String, Vec<u8>)>, PackageError> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for (part, bytes) in part_bytes {
        // 標準 part：域 2 已判過 well-formedness，此處只取已判為 well-formed 者。
        if preflight_xml_with_limits(bytes, control, limits).is_ok() {
            entries.push((part.as_str().to_owned(), bytes.clone()));
        }
    }

    // **archive 只開一次。**
    //
    // 逐 entry 呼叫 `read_entry()` 會**每次重建 `ZipArchive`**，
    // 而建構會解析整份 central directory ⇒ 對 N 個 entry 的封裝是 **O(N²)**。
    // 實測：`fixtures/corpus/CORPUS-LARGE.ods`（**10,000 個 entry**）在那個寫法下
    // 直接撞穿 60 秒 deadline，把一份原本 `valid` 的文件變成 tool failure。
    // 這不是理論顧慮——它是本 ADR 實作時第一版就踩到的真實回歸。
    let candidates: Vec<&str> = inspection
        .entries
        .iter()
        .filter(|entry| !entry.name.ends_with('/'))
        .filter(|entry| !STANDARD_PARTS.iter().any(|(_, name)| *name == entry.name))
        .map(|entry| entry.name.as_str())
        .collect();
    if !candidates.is_empty() {
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        let mut archive =
            ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
        for name in candidates {
            control.check()?;
            let Ok(mut file) = archive.by_name(name) else {
                continue;
            };
            if file.size() > limits.max_entry_uncompressed_bytes {
                return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
            }
            // **先嗅探再決定要不要讀完**：非 XML 的 entry（PNG、字型、二進位）
            // 只付一個 head 的代價。ODF 封裝裡絕大多數額外 entry 是這一類。
            let mut head = [0_u8; XML_SNIFF_HEAD_BYTES];
            let mut filled = 0usize;
            while filled < head.len() {
                let count = file
                    .read(&mut head[filled..])
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                filled += count;
            }
            if !looks_like_xml(&head[..filled]) {
                continue;
            }
            let capacity = usize::try_from(file.size())
                .map_err(|_| PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"))?;
            let mut bytes = Vec::with_capacity(capacity);
            bytes.extend_from_slice(&head[..filled]);
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                control.check()?;
                let count = file
                    .read(&mut buffer)
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                if bytes.len() + count > capacity.max(filled) {
                    return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
            // fail-open 界限（ADR-0059 §2.3）：非 well-formed 即跳過，**不發診斷**。
            if preflight_xml_with_limits(&bytes, control, limits).is_err() {
                continue;
            }
            entries.push((name.to_owned(), bytes));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

/// 嗅探用的 head 長度。夠容納 BOM、前導空白與 `<`；不夠長的 entry 照樣可判。
const XML_SNIFF_HEAD_BYTES: usize = 64;

/// 內容嗅探：跳過 **UTF-8** BOM 與前導空白後是否以 `<` 起首。
///
/// **只剝 UTF-8 BOM**——UTF-16 的 XML（開頭 `0xFF 0xFE`／`0xFE 0xFF`）判為非 XML
/// 而跳過。這與 `preflight_xml_with_limits()` 只收 UTF-8 一致，
/// 且已登錄為具名的 fail-open 界限（ADR-0059 §2.3.1）。
/// 初版註解寫「UTF-8/UTF-16 BOM」，與實作不符；獨立覆核 M1 查出。
///
/// 不看副檔名（ADR-0059 §2.1）。判定寬鬆是刻意的——真正的關卡是後面的
/// `preflight_xml_with_limits()`；本函式只負責**不要對每一張 PNG 都跑 XML parser**。
fn looks_like_xml(bytes: &[u8]) -> bool {
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    body.iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'<')
}

fn check_xlink_references(
    xml: &str,
    part: &str,
    archive_names: &BTreeSet<String>,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) {
    let mut reader = NsReader::from_str(xml);
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return,
        };
        let start = match event {
            Event::Start(start) | Event::Empty(start) => start,
            Event::Eof => return,
            _ => continue,
        };
        let (element_namespace, element_local) = reader.resolver().resolve_element(start.name());
        let element_namespace = match element_namespace {
            ResolveResult::Bound(Namespace(value)) => value.to_vec(),
            ResolveResult::Unbound | ResolveResult::Unknown(_) => Vec::new(),
        };
        let element_local = element_local.as_ref().to_vec();
        for attribute in start.attributes().flatten() {
            let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
            if !matches!(namespace, ResolveResult::Bound(Namespace(value)) if value == XLINK_NS)
                || local.as_ref() != b"href"
            {
                continue;
            }
            let Ok(value) = attribute.normalized_value(quick_xml::XmlVersion::Implicit1_0) else {
                continue;
            };
            let href = value.as_ref();
            if external_reference(href) {
                diagnostics.push(external_reference_diagnostic(
                    part,
                    &element_namespace,
                    &element_local,
                    ABSOLUTE_EXTERNAL_CAUSE,
                ));
                continue;
            }
            match resolve_package_reference(part, href) {
                // ADR-0058 §3.5：三個規範上不同的情形，處置同為零 diagnostic。
                // 逐一列出而不用 `_`，使日後新增歸類必須在此明示落點。
                Ok(
                    PackageReferenceTarget::SameDocument
                    | PackageReferenceTarget::PackageRoot
                    | PackageReferenceTarget::SelfDirectory,
                ) => {}
                Ok(PackageReferenceTarget::Target(target))
                    if archive_names.contains(&target)
                        || directory_target_present(&archive_names, &target) => {}
                Ok(PackageReferenceTarget::Target(_)) => diagnostics.push(
                    xlink_dangling_diagnostic(part, &element_namespace, &element_local),
                ),
                // ADR-0043 §6.1：逃出套件根的相對參照依 ODF Part 2 §3.7 是
                // **外部參照**，不是套件錯誤——規範為它定義了對 package base
                // IRI 的解析。故改發 `ODF_EXTERNAL_REFERENCE`，且**不套用**
                // `xlink:actuate` 分級：外部目標存不存在不可觀察，與
                // `https://` 同格，一律 warning。
                Err(PackageReferenceError::EscapesRoot) => {
                    diagnostics.push(external_reference_diagnostic(
                        part,
                        &element_namespace,
                        &element_local,
                        RELATIVE_EXTERNAL_CAUSE,
                    ));
                }
                // 其餘維持無條件 error（ADR-0043 §6.3；ADR-0058 §3.3.4 的
                // `PercentEncodingInvalid` 同落此處，不鑄新公開碼）。
                Err(
                    PackageReferenceError::AbsolutePath
                    | PackageReferenceError::InvalidCharacter
                    | PackageReferenceError::ColonInComponent
                    | PackageReferenceError::PercentEncodingInvalid,
                ) => diagnostics.push(package_reference_error_diagnostic(
                    part,
                    &element_namespace,
                    &element_local,
                )),
            }
        }
    }
}

fn classify_xlink_element(namespace: &[u8], local: &[u8]) -> Option<XlinkActuate> {
    XLINK_ELEMENT_CLASSIFICATIONS.iter().find_map(
        |(candidate_namespace, candidate_local, classification)| {
            (*candidate_namespace == namespace && *candidate_local == local)
                .then_some(*classification)
        },
    )
}

fn expanded_element_name(namespace: &[u8], local: &[u8]) -> String {
    format!(
        "{{{}}}{}",
        String::from_utf8_lossy(namespace),
        String::from_utf8_lossy(local)
    )
}

/// 懸空的套件內參照：解析成功、但目標不在套件裡。
///
/// **只有這一條走 `xlink:actuate` 分級**（ADR-0041 §6.1）——分級的正當性是
/// 「**可觀察的**缺失依載入時機分輕重」，而套件內目標的存在與否確實可觀察。
fn xlink_dangling_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
) -> ValidationDiagnostic {
    let diagnostic = ValidationDiagnostic::new(
        ValidationCode::OdfReferenceMissing,
        ValidationCategory::Reference,
        Some(part),
    )
    .cause(Some(PACKAGE_REFERENCE_MISSING_CAUSE))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )));
    if classify_xlink_element(element_namespace, element_local) == Some(XlinkActuate::OnRequest) {
        diagnostic.warning()
    } else {
        diagnostic
    }
}

/// 指向套件外的參照——帶 scheme 的絕對參照，或逃出套件根的相對參照。
///
/// **一律 warning，不分級**（ADR-0043 §6.1）：外部目標存不存在**不可觀察**，
/// 本 library 從不 dereference `xlink:href`。`cause` 區分兩種外部性，因為
/// 「文件單獨搬移後會不會斷」對它們的答案不同（ADR-0043 §6.2）。
fn external_reference_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
    cause: &'static str,
) -> ValidationDiagnostic {
    ValidationDiagnostic::new(
        ValidationCode::OdfExternalReference,
        ValidationCategory::Reference,
        Some(part),
    )
    .cause(Some(cause))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )))
    .warning()
}

/// 路徑本身不是合法的套件內路徑：開頭 `/`、含 `\` 或 `\0`、組件含 `:`。
///
/// **無條件 error。** `EscapesRoot` 自 ADR-0043 起**不再**經過本函式。
fn package_reference_error_diagnostic(
    part: &str,
    element_namespace: &[u8],
    element_local: &[u8],
) -> ValidationDiagnostic {
    ValidationDiagnostic::new(
        ValidationCode::OdfPackageInvalid,
        ValidationCategory::Package,
        Some(part),
    )
    .cause(Some(PATH_INVALID_CAUSE))
    .subject(Some(expanded_element_name(
        element_namespace,
        element_local,
    )))
}

fn external_reference(value: &str) -> bool {
    if value.starts_with("//") {
        return true;
    }
    let prefix = value.split(['/', '#', '?']).next().unwrap_or("");
    prefix.contains(':')
}

/// ADR-0058：依 ODF Packages §3.7 解析套件內的相對 IRI。
///
/// **基底是含該 IRI 的 part 所在目錄**（步驟 1／5／6／11），逐 part 適用——
/// 不以「子文件」為單位（§3.1 明文沒有單憑路徑判定子文件的演算法，
/// 掛在那個概念上會製造規範不存在的判定義務）。
///
/// **百分號：只解 IRI-origin 段，且在解析之後**（§3.3.1／§3.3.2）。
/// 步驟 12 逐字要求區分段的來源：「Path segments in the relative IRI buffer that
/// originally came from the relative IRI shall be interpreted according to IRI syntax
/// rules, while segments that originally came from the file entry path must be
/// interpreted according to Zip path name syntax rules.」
/// ⇒ 來自 part 目錄前綴的段**原樣保留**（Zip 檔名記法，字面 `%` 就是字面 `%`），
/// 來自 href 的段各自解碼一次。
///
/// 順序不可對調：RFC 3986 §2.4「the components and subcomponents … must be parsed
/// and separated before the percent-encoded octets within those components can be
/// safely decoded, as otherwise the data may be mistaken for component delimiters」。
/// 先解 `%2F` 再切 path 會把資料 octet 誤當 delimiter；先解 `%2E%2E` 再消 dot-segment
/// 會把資料名稱誤當導航。
fn resolve_package_reference(
    part: &str,
    value: &str,
) -> Result<PackageReferenceTarget, PackageReferenceError> {
    let value = value.split(['#', '?']).next().unwrap_or("");
    if value.is_empty() {
        // §3.7 步驟 4：path-empty ⇒ same-document reference（RFC 3986 §4.4）。
        return Ok(PackageReferenceTarget::SameDocument);
    }
    if value.starts_with('/') {
        return Err(PackageReferenceError::AbsolutePath);
    }
    if value.contains('\\') || value.contains('\0') {
        return Err(PackageReferenceError::InvalidCharacter);
    }
    let part_directory = part.rsplit_once('/').map_or("", |(parent, _)| parent);
    // (段, 是否來自 relative IRI)。provenance 必須留到解碼階段——
    // 對合成後的整條路徑呼叫一次 decoder 會破壞來自 part 前綴的字面 `%`。
    let mut components: Vec<(&str, bool)> = if part_directory.is_empty() {
        Vec::new()
    } else {
        part_directory.split('/').map(|s| (s, false)).collect()
    };
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if components.pop().is_none() {
                    return Err(PackageReferenceError::EscapesRoot);
                }
            }
            value if value.contains(':') => return Err(PackageReferenceError::ColonInComponent),
            value => components.push((value, true)),
        }
    }
    if components.is_empty() {
        // §3.7 步驟 12：空 buffer 即 package root。
        return Ok(PackageReferenceTarget::PackageRoot);
    }
    let mut resolved = String::new();
    for (segment, from_relative_iri) in components {
        if !resolved.is_empty() {
            resolved.push('/');
        }
        if from_relative_iri {
            resolved.push_str(&decode_iri_segment(segment)?);
        } else {
            resolved.push_str(segment);
        }
    }
    if !part_directory.is_empty() && resolved == part_directory {
        return Ok(PackageReferenceTarget::SelfDirectory);
    }
    Ok(PackageReferenceTarget::Target(resolved))
}

/// ADR-0058 §3.3：單一 **IRI-origin** 路徑段的百分號解碼。
///
/// 自 `inspect.rs::decode_manifest_path()` **搬家**而來——解碼器屬於 IRI 面，
/// 不屬於 manifest 面（`manifest:full-path` 依 §4.16.4 是 Zip 檔名記法的 `string`，
/// 字面 `%` 就是字面 `%`）。
///
/// **圍欄**（§3.3.3）：解碼得到 octets，而 ZIP filename 的 byte 編碼由 APPNOTE 決定
/// ——三版 ODF 逐字引用的 **APPNOTE 6.2.0 對此完全沉默**（`Bit 11: Currently unused.`，
/// 全文零 charset 規則）。⇒ 解碼結果非合法 UTF-8 即拒絕。
/// **這不是宣稱那樣的 href 不合法，是宣稱本 library 不判定它。**
fn decode_iri_segment(segment: &str) -> Result<String, PackageReferenceError> {
    if !segment.contains('%') {
        return Ok(segment.to_owned());
    }
    let bytes = segment.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut position = 0usize;
    while position < bytes.len() {
        if bytes[position] != b'%' {
            output.push(bytes[position]);
            position += 1;
            continue;
        }
        if position + 2 >= bytes.len() {
            return Err(PackageReferenceError::PercentEncodingInvalid);
        }
        let high = hex_nibble(bytes[position + 1])?;
        let low = hex_nibble(bytes[position + 2])?;
        let decoded = high << 4 | low;
        // 解出 delimiter 或 NUL：資料 octet 被解成路徑結構，正是 RFC 3986 §2.4
        // 警告的「data mistaken for component delimiters」。本段已切分完畢，
        // 故此處只能拒絕，不能重新切分。
        if matches!(decoded, 0 | b'/' | b'\\') {
            return Err(PackageReferenceError::PercentEncodingInvalid);
        }
        output.push(decoded);
        position += 3;
    }
    String::from_utf8(output).map_err(|_| PackageReferenceError::PercentEncodingInvalid)
}

fn hex_nibble(value: u8) -> Result<u8, PackageReferenceError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(PackageReferenceError::PercentEncodingInvalid),
    }
}

/// ADR-0058 §3.4：目標為套件內**目錄**時的存在性判定。
///
/// ODF Packages §4.3 三版逐字：「**Directories have no corresponding file entries
/// within the Zip file.**」而 §3.7 步驟 12 又說參照可指向「a file or **directory**
/// name」。兩句合起來，以字面 entry 判定目錄存在在規範上不可能是對的。
///
/// **必須比對 `<target>/` 而非 `<target>`**：否則 `Object 1x/a.png` 會使
/// `Object 1` 看似存在。ADR-0024 在 manifest 面踩過同一個坑。
fn directory_target_present(archive_names: &BTreeSet<String>, target: &str) -> bool {
    let prefix = format!("{target}/");
    archive_names.iter().any(|name| name.starts_with(&prefix))
}

fn check_image_media_types<R: Read + Seek>(
    reader: &mut R,
    manifest_types: &BTreeMap<String, String>,
    limits: &ResourceLimits,
    control: &ExecutionControl,
    diagnostics: &mut Vec<ValidationDiagnostic>,
) -> Result<(), PackageError> {
    // **archive 只開一次**（ADR-0059 §3.5 的通則）。
    //
    // 舊寫法逐張圖片呼叫 `read_entry_prefix()`，而那個函式**每次重建
    // `ZipArchive`** ⇒ 解析整份 central directory ⇒ **O(N²)**。
    // 實測（宣告 N 張 `image/png`）：500 → 0.67s、1,000 → 2.21s、2,000 → 8.75s
    // ——乾淨的平方曲線。外插約 5,500 張即撞穿 60 秒 deadline，
    // 而 `max_entries` 是 10,000 ⇒ **在可受理範圍內就能把一份 valid 文件變成
    // tool failure**，與域 5 第一版實作的失敗類完全同型。
    //
    // 這是 ADR-0059 **之前就存在**的缺陷（獨立覆核 M5 查出，本方複現），
    // 於同批修正——輸出逐份不變，只是不再重建 archive。
    let images: Vec<(&String, &String)> = manifest_types
        .iter()
        .filter(|(_, media_type)| matches!(media_type.as_str(), "image/png" | "image/jpeg"))
        .collect();
    if images.is_empty() {
        return Ok(());
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    for (path, media_type) in images {
        control.check()?;
        let mut prefix = [0_u8; IMAGE_SNIFF_PREFIX_BYTES];
        let mut filled = 0usize;
        {
            let Ok(mut file) = archive.by_name(path) else {
                continue;
            };
            if file.size() > limits.max_entry_uncompressed_bytes {
                return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
            }
            while filled < prefix.len() {
                let count = file
                    .read(&mut prefix[filled..])
                    .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
                if count == 0 {
                    break;
                }
                filled += count;
            }
        }
        let observed = sniff_image(&prefix[..filled]);
        if observed.is_some_and(|value| value != media_type) {
            diagnostics.push(
                ValidationDiagnostic::new(
                    ValidationCode::OdfPackageInvalid,
                    ValidationCategory::Package,
                    Some(path),
                )
                .cause(Some("ODF_RESOURCE_MEDIA_TYPE_MISMATCH")),
            );
        }
    }
    Ok(())
}

/// 影像嗅探讀的 prefix 長度。與舊 `read_entry_prefix(.., 16, ..)` 相同。
const IMAGE_SNIFF_PREFIX_BYTES: usize = 16;

fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else {
        None
    }
}

fn read_entry<R: Read + Seek>(
    reader: &mut R,
    name: &str,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<Vec<u8>, PackageError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut archive =
        ZipArchive::new(reader).map_err(|_| PackageError::code("ZIP_DECODER_REJECTED"))?;
    let mut file = archive
        .by_name(name)
        .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
    if file.size() > limits.max_entry_uncompressed_bytes {
        return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
    }
    let capacity = usize::try_from(file.size())
        .map_err(|_| PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"))?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        control.check()?;
        let count = file
            .read(&mut buffer)
            .map_err(|_| PackageError::code("ZIP_ENTRY_READ_FAILED"))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() as u64 > limits.max_entry_uncompressed_bytes {
            return Err(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        }
    }
    Ok(bytes)
}

fn hash_source<R: Read + Seek>(
    reader: &mut R,
    limits: &ResourceLimits,
    control: &ExecutionControl,
) -> Result<String, PackageError> {
    use sha2::{Digest, Sha256};
    let bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    if bytes > limits.max_source_bytes {
        return Err(PackageError::code("LIMIT_SOURCE_SIZE_EXCEEDED"));
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        control.check()?;
        let count = reader
            .read(&mut buffer)
            .map_err(|_| PackageError::code("SOURCE_IO_ERROR"))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("String write cannot fail");
    }
    Ok(output)
}

/// ADR-0027：把 `PackageError` 分類為公開診斷，`cause` 保留原始核心碼。
///
/// protocol 層把所有 `LIMIT_*`／`XML_LIMIT_*` 摺疊為單一 `RESOURCE_VALIDATION_LIMIT`，
/// 呼叫端因而無從得知是哪一道邊界。此函式讓非 validate 路徑也能附上同樣的診斷。
#[must_use]
pub fn diagnose_package_error(error: &PackageError) -> ValidationDiagnostic {
    package_error_diagnostic(error.clone())
}

/// response schema 的 `$defs/diagnostic.cause` 上限（`maxLength: 128`）。
const MAX_CAUSE_CHARS: usize = 128;

/// ADR-0027：`cause` 保留原始核心碼。
/// ADR-0035 §2.5.1：需要定位時，於其後以單一 `:` 接上詞彙定位。
///
/// 核心碼依既有慣例不含 `:`，故**以第一個 `:` 切分即可還原兩者**。
/// 定位本身可以是巢狀的 `<碼>:<定位>`（例如 `repair` 把被吞掉的投影碼
/// 連同其定位一併帶出），逐層切分即可。
///
/// **上限**：組合後若超過 `MAX_CAUSE_CHARS`，截斷**定位後綴**並以 `…` 標示；
/// 核心碼永遠完整保留。寧可定位不完整，不可讓回應違反自己的 response schema
/// ——後者會把一個「文件有問題」的診斷變成一個 tool failure。
fn compose_cause(code: String, detail: Option<String>) -> String {
    let Some(detail) = detail else {
        return code;
    };
    let composed = format!("{code}:{detail}");
    if composed.chars().count() <= MAX_CAUSE_CHARS {
        return composed;
    }
    if code.chars().count() >= MAX_CAUSE_CHARS {
        return code.chars().take(MAX_CAUSE_CHARS).collect();
    }
    let mut truncated: String = composed.chars().take(MAX_CAUSE_CHARS - 1).collect();
    truncated.push('…');
    truncated
}

fn package_error_diagnostic(error: PackageError) -> ValidationDiagnostic {
    let source = error.into_diagnostic();
    let code = source.code.as_str();
    let (public_code, category) = if resource_cause(code) {
        (
            ValidationCode::OdfValidationResourceLimit,
            ValidationCategory::ResourceLimit,
        )
    } else if xml_cause(code) {
        (ValidationCode::OdfXmlMalformed, ValidationCategory::Xml)
    } else if reference_cause(code) {
        (
            ValidationCode::OdfReferenceMissing,
            ValidationCategory::Reference,
        )
    } else if tool_cause(code) {
        (
            ValidationCode::OdfValidatorFailure,
            ValidationCategory::ToolFailure,
        )
    } else {
        (
            ValidationCode::OdfPackageInvalid,
            ValidationCategory::Package,
        )
    };
    ValidationDiagnostic::new(public_code, category, source.part)
        .cause(Some(compose_cause(source.code, source.detail)))
}

fn adapter_diagnostic(source: AdapterDiagnostic) -> ValidationDiagnostic {
    let code = match source.code {
        AdapterCode::OdfXmlMalformed => ValidationCode::OdfXmlMalformed,
        AdapterCode::OdfSchemaInvalid => ValidationCode::OdfSchemaInvalid,
        AdapterCode::OdfSchemaAssetMissing => ValidationCode::OdfSchemaAssetMissing,
        AdapterCode::OdfSchemaHashMismatch => ValidationCode::OdfSchemaHashMismatch,
        AdapterCode::OdfValidatorFailure => ValidationCode::OdfValidatorFailure,
    };
    let category = match source.category {
        AdapterCategory::Xml => ValidationCategory::Xml,
        AdapterCategory::Schema => ValidationCategory::Schema,
        AdapterCategory::ToolFailure => ValidationCategory::ToolFailure,
    };
    ValidationDiagnostic::new(code, category, Some(source.part))
        .position(source.line, source.column)
        .schema_asset(source.schema_asset_id)
        .subject(source.subject)
}

fn adapter_action<T>(
    action: impl FnOnce() -> Result<T, odf_relaxng::AdapterError>,
) -> Result<T, ValidationDiagnostic> {
    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(adapter_diagnostic(error.into_diagnostic())),
        Err(_) => Err(ValidationDiagnostic::new(
            ValidationCode::OdfValidatorFailure,
            ValidationCategory::ToolFailure,
            None::<String>,
        )
        .cause(Some("VALIDATOR_PANIC"))),
    }
}

fn diagnostic_with_part(mut diagnostic: ValidationDiagnostic, part: &str) -> ValidationDiagnostic {
    diagnostic.part = Some(part.to_owned());
    diagnostic
}

fn is_tool_failure_code(code: ValidationCode) -> bool {
    matches!(
        code,
        ValidationCode::OdfValidationResourceLimit
            | ValidationCode::OdfValidatorFailure
            | ValidationCode::OdfSchemaAssetMissing
            | ValidationCode::OdfSchemaHashMismatch
    )
}

/// ADR-0055 §3.4：判斷收斂為 `limits::classify_resource_code()` 一份。
fn resource_cause(code: &str) -> bool {
    crate::limits::classify_resource_code(code).is_some()
}

fn xml_cause(code: &str) -> bool {
    code.starts_with("XML_")
        || matches!(
            code,
            "ODF_MANIFEST_XML_INVALID"
                | "ODF_MANIFEST_DOCTYPE_FORBIDDEN"
                | "ODF_MANIFEST_ENTITY_REFERENCE_FORBIDDEN"
                | "ODF_MANIFEST_NAMESPACE_PREFIX_UNKNOWN"
        )
}

fn reference_cause(code: &str) -> bool {
    matches!(
        code,
        "ODF_MANIFEST_RESOURCE_MISSING" | "ODF_MANIFEST_ARCHIVE_RESOURCE_UNLISTED"
    )
}

fn tool_cause(code: &str) -> bool {
    matches!(
        code,
        "SOURCE_IO_ERROR"
            | "SOURCE_CHANGED_DURING_INSPECTION"
            | "ZIP_ENTRY_READ_FAILED"
            | "JSON_SERIALIZATION_FAILED"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use quick_xml::events::BytesStart;
    use quick_xml::name::PrefixDeclaration;
    use sha2::{Digest, Sha256};
    use std::io::Cursor;

    const REPOSITORY_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    const RESOURCE_FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/resource-failures"
    );
    const ALIEN_FIXTURE_ROOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/alien-profile-correction"
    );
    const RNG_NS: &[u8] = b"http://relaxng.org/ns/structure/1.0";

    #[derive(Debug)]
    struct RngNode {
        namespace: Vec<u8>,
        local: Vec<u8>,
        attributes: BTreeMap<String, String>,
        text: String,
        children: Vec<RngNode>,
    }

    #[derive(Debug, Default)]
    struct RngScope {
        element_names: Vec<String>,
        href: bool,
        actuate: BTreeSet<String>,
        refs: BTreeSet<String>,
    }

    fn rng_node(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> RngNode {
        let (namespace, local) = reader.resolver().resolve_element(start.name());
        let namespace = match namespace {
            ResolveResult::Bound(Namespace(value)) => value.to_vec(),
            ResolveResult::Unbound | ResolveResult::Unknown(_) => Vec::new(),
        };
        let attributes = start
            .attributes()
            .map(|attribute| {
                let attribute = attribute.unwrap();
                let key = String::from_utf8(attribute.key.as_ref().to_vec()).unwrap();
                let value = attribute
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .unwrap()
                    .into_owned();
                (key, value)
            })
            .collect();
        RngNode {
            namespace,
            local: local.as_ref().to_vec(),
            attributes,
            text: String::new(),
            children: Vec::new(),
        }
    }

    fn append_rng_node(roots: &mut Vec<RngNode>, stack: &mut [RngNode], node: RngNode) {
        if let Some(parent) = stack.last_mut() {
            parent.children.push(node);
        } else {
            roots.push(node);
        }
    }

    fn parse_rng_tree(schema: &str) -> (RngNode, BTreeMap<String, String>) {
        let mut reader = NsReader::from_str(schema);
        let mut roots = Vec::new();
        let mut stack = Vec::new();
        let mut bindings = BTreeMap::new();
        loop {
            match reader.read_event().unwrap() {
                Event::Start(start) => {
                    for (prefix, namespace) in reader.resolver().bindings() {
                        let prefix = match prefix {
                            PrefixDeclaration::Default => String::new(),
                            PrefixDeclaration::Named(value) => {
                                String::from_utf8(value.to_vec()).unwrap()
                            }
                        };
                        bindings.insert(
                            prefix,
                            String::from_utf8(namespace.as_ref().to_vec()).unwrap(),
                        );
                    }
                    stack.push(rng_node(&reader, &start));
                }
                Event::Empty(start) => {
                    let node = rng_node(&reader, &start);
                    append_rng_node(&mut roots, &mut stack, node);
                }
                Event::End(_) => {
                    let node = stack.pop().unwrap();
                    append_rng_node(&mut roots, &mut stack, node);
                }
                Event::Text(text) => {
                    if let Some(node) = stack.last_mut() {
                        node.text.push_str(&text.xml10_content().unwrap());
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        assert!(stack.is_empty());
        assert_eq!(roots.len(), 1);
        (roots.pop().unwrap(), bindings)
    }

    fn rng_values(node: &RngNode, values: &mut BTreeSet<String>) {
        if node.namespace == RNG_NS && node.local == b"value" {
            values.insert(node.text.trim().to_owned());
        }
        for child in &node.children {
            rng_values(child, values);
        }
    }

    fn rng_element_names(node: &RngNode, names: &mut Vec<String>) {
        if node.namespace == RNG_NS && node.local == b"name" {
            names.push(node.text.trim().to_owned());
            return;
        }
        for child in &node.children {
            if !(child.namespace == RNG_NS
                && matches!(child.local.as_slice(), b"element" | b"define"))
            {
                rng_element_names(child, names);
            }
        }
    }

    fn collect_rng_scopes(
        node: &RngNode,
        current_scope: Option<usize>,
        scopes: &mut Vec<RngScope>,
        defines: &mut BTreeMap<String, Vec<usize>>,
        elements: &mut Vec<usize>,
    ) {
        let is_rng = node.namespace == RNG_NS;
        let mut current_scope = current_scope;
        if is_rng && matches!(node.local.as_slice(), b"element" | b"define") {
            let index = scopes.len();
            let mut scope = RngScope::default();
            if node.local == b"element" {
                if let Some(name) = node.attributes.get("name") {
                    scope.element_names.push(name.clone());
                } else {
                    rng_element_names(node, &mut scope.element_names);
                }
                if !scope.element_names.is_empty() {
                    elements.push(index);
                }
            } else {
                let name = node.attributes.get("name").cloned().unwrap();
                defines.entry(name).or_default().push(index);
            }
            scopes.push(scope);
            current_scope = Some(index);
        }
        if let Some(index) = current_scope {
            if is_rng && node.local == b"attribute" {
                match node.attributes.get("name").map(String::as_str) {
                    Some("xlink:href") => scopes[index].href = true,
                    Some("xlink:actuate") => rng_values(node, &mut scopes[index].actuate),
                    _ => {}
                }
            } else if is_rng && node.local == b"ref" {
                scopes[index]
                    .refs
                    .insert(node.attributes.get("name").cloned().unwrap());
            }
        }
        for child in &node.children {
            collect_rng_scopes(child, current_scope, scopes, defines, elements);
        }
    }

    fn expand_schema_qname(qname: &str, bindings: &BTreeMap<String, String>) -> (String, String) {
        let (prefix, local) = qname.split_once(':').unwrap();
        (bindings.get(prefix).unwrap().clone(), local.to_owned())
    }

    fn derive_xlink_classifications(schema: &str) -> BTreeMap<(String, String), XlinkActuate> {
        let (root, bindings) = parse_rng_tree(schema);
        let mut scopes = Vec::new();
        let mut defines = BTreeMap::new();
        let mut elements = Vec::new();
        collect_rng_scopes(&root, None, &mut scopes, &mut defines, &mut elements);

        let mut derived = BTreeMap::new();
        for element in elements {
            let mut pending = vec![element];
            let mut visited = BTreeSet::new();
            let mut actuate = BTreeSet::new();
            let mut undeclared = false;
            let mut href_reachable = false;
            while let Some(index) = pending.pop() {
                if !visited.insert(index) {
                    continue;
                }
                let scope = &scopes[index];
                if scope.href {
                    href_reachable = true;
                    if scope.actuate.is_empty() {
                        undeclared = true;
                    } else {
                        actuate.extend(scope.actuate.iter().cloned());
                    }
                }
                for reference in &scope.refs {
                    if let Some(targets) = defines.get(reference) {
                        pending.extend(targets.iter().copied());
                    }
                }
            }
            if !href_reachable {
                continue;
            }
            assert!(
                actuate.len() <= 1,
                "元素可達多個相異 xlink:actuate：{:?}",
                actuate
            );
            assert!(
                !(undeclared && !actuate.is_empty()),
                "元素同時可達已宣告與未宣告 actuate 的 href scope"
            );
            let classification = match actuate.iter().next().map(String::as_str) {
                Some("onLoad") => XlinkActuate::OnLoad,
                Some("onRequest") => XlinkActuate::OnRequest,
                None if undeclared => XlinkActuate::Undeclared,
                value => panic!("未預期的 xlink:actuate：{value:?}"),
            };
            for name in &scopes[element].element_names {
                assert!(
                    derived
                        .insert(expand_schema_qname(name, &bindings), classification)
                        .is_none(),
                    "元素 expanded name 重複"
                );
            }
        }
        derived
    }

    fn runtime_xlink_classifications() -> BTreeMap<(String, String), XlinkActuate> {
        XLINK_ELEMENT_CLASSIFICATIONS
            .iter()
            .map(|(namespace, local, classification)| {
                (
                    (
                        String::from_utf8(namespace.to_vec()).unwrap(),
                        String::from_utf8(local.to_vec()).unwrap(),
                    ),
                    *classification,
                )
            })
            .collect()
    }

    fn xlink_diagnostics(
        namespace: &str,
        prefix: &str,
        local: &str,
        href: &str,
    ) -> Vec<ValidationDiagnostic> {
        let xml = format!(
            r#"<{prefix}:{local} xmlns:{prefix}="{namespace}" xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="{href}"/>"#
        );
        let mut diagnostics = Vec::new();
        check_xlink_references(&xml, "content.xml", &BTreeSet::new(), &mut diagnostics);
        diagnostics
    }

    #[test]
    fn validation_version只接受白名單() {
        assert_eq!(parse_version("1.1"), Some(OdfVersion::V1_1));
        assert_eq!(parse_version("1.2"), Some(OdfVersion::V1_2));
        assert_eq!(parse_version("1.4"), Some(OdfVersion::V1_4));
        assert_eq!(parse_version("1.5"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version(" 1.4 "), None, "R-3：不 trim");
    }

    #[test]
    fn validation_version矛盾不選schema() {
        let mut diagnostics = Vec::new();
        let declarations = vec![
            ("content.xml".to_owned(), "1.3".to_owned()),
            ("styles.xml".to_owned(), "1.4".to_owned()),
        ];
        assert_eq!(
            select_version(&declarations, RoutedVersion::Version(OdfVersion::V1_3), None, &mut diagnostics),
            None
        );
        assert_eq!(diagnostics[0].code, ValidationCode::OdfVersionConflict);
    }

    #[test]
    fn adr0041_runtime分類表與schema_lock各版本雙向相等且無跨scope衝突() {
        let catalog = SchemaCatalog::load_from_repository_root(REPOSITORY_ROOT).unwrap();
        let lock: serde_json::Value = serde_json::from_slice(
            &std::fs::read(Path::new(REPOSITORY_ROOT).join("schemas/schema-lock.json")).unwrap(),
        )
        .unwrap();
        let expected = runtime_xlink_classifications();
        assert_eq!(expected.len(), 36);
        let mut versions = BTreeSet::new();
        // ADR-0090 落地量得：ODF 1.1 的 document schema 導出 32 列，是 runtime 表的**子映射**
        // （缺 `chart:chart`、`db:component`、`db:connection-resource`、`db:file-based-database`
        // 四列——1.1 無 database 命名空間），交集上分類逐列相同。故雙向相等改在**聯集**上課：
        // 每版導出者 ⊆ runtime 表且值相同（無跨版本衝突）、所有版本之聯集 ＝ runtime 表。
        // 任一版本新增 runtime 表沒有的元素仍紅；任一元素自**所有**版本消失仍紅。
        let mut union: BTreeMap<(String, String), XlinkActuate> = BTreeMap::new();
        for asset in lock["assets"].as_array().unwrap() {
            if asset["role"] != "document" {
                continue;
            }
            let version_text = asset["odfVersion"].as_str().unwrap();
            let version = parse_version(version_text)
                .unwrap_or_else(|| panic!("schema lock 出現未支援版本：{version_text}"));
            assert!(versions.insert(version), "document schema 版本重複");
            let identity = catalog
                .asset(version, odf_relaxng::SchemaRole::Document)
                .unwrap();
            assert_eq!(
                identity.local_path,
                Path::new(asset["localPath"].as_str().unwrap())
            );
            let (_, schema) = catalog
                .read_verified_asset(version, odf_relaxng::SchemaRole::Document)
                .unwrap();
            let derived = derive_xlink_classifications(&schema);
            for (key, classification) in &derived {
                assert_eq!(
                    expected.get(key),
                    Some(classification),
                    "ODF {version_text} 元素層分類漂移：{key:?}"
                );
                if let Some(previous) = union.insert(key.clone(), *classification) {
                    assert_eq!(previous, *classification, "跨版本分類衝突：{key:?}");
                }
            }
        }
        assert!(
            !versions.is_empty(),
            "schema lock 必須至少有一份 document schema"
        );
        assert_eq!(union, expected, "runtime 表必須恰為所有鎖定 document schema 導出之聯集");
    }

    #[test]
    fn adr0041_onload斷鏈維持error() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(DRAW_NS).unwrap(),
            "draw",
            "image",
            "Pictures/missing.png",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfReferenceMissing);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}image")
        );
    }

    #[test]
    fn adr0041_onrequest斷鏈降為warning() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(META_NS).unwrap(),
            "meta",
            "template",
            "Normal.dotm",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfReferenceMissing);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:meta:1.0}template")
        );
    }

    #[test]
    fn adr0041_未宣告actuate斷鏈維持error() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(ANIM_NS).unwrap(),
            "anim",
            "audio",
            "Sounds/missing.wav",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
    }

    #[test]
    fn adr0041_不在表中的外來元素斷鏈維持error() {
        let diagnostics =
            xlink_diagnostics("urn:example:foreign", "foreign", "resource", "missing.bin");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_PACKAGE_REFERENCE_MISSING")
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:example:foreign}resource")
        );
    }

    #[test]
    fn adr0044_必要part規則為至少其一() {
        let manifest_types = BTreeMap::from([
            ("content.xml".to_owned(), "text/xml".to_owned()),
            ("styles.xml".to_owned(), "text/xml".to_owned()),
        ]);

        for archive_names in [
            BTreeSet::from(["content.xml".to_owned(), "styles.xml".to_owned()]),
            BTreeSet::from(["content.xml".to_owned()]),
            BTreeSet::from(["styles.xml".to_owned()]),
        ] {
            let mut diagnostics = Vec::new();
            check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
            assert!(diagnostics.is_empty(), "{archive_names:?}: {diagnostics:?}");
        }

        let mut diagnostics = Vec::new();
        check_required_parts(&BTreeSet::new(), &BTreeMap::new(), &mut diagnostics);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfPackageInvalid);
        assert_eq!(diagnostics[0].category, ValidationCategory::Package);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_DOCUMENT_PARTS_ABSENT")
        );
        assert_eq!(diagnostics[0].part, None);
    }

    #[test]
    fn adr0044_缺一個必要part不得產生diagnostic() {
        // ADR-0044 §6.1 的專責反回歸主張：規則是「至少其一」，不能退回
        // `content.xml` 與 `styles.xml` 兩者皆須的舊行為。
        let archive_names = BTreeSet::from(["content.xml".to_owned()]);
        let manifest_types = BTreeMap::from([("content.xml".to_owned(), "text/xml".to_owned())]);
        let mut diagnostics = Vec::new();
        check_required_parts(&archive_names, &manifest_types, &mut diagnostics);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    fn assert_unconditional_path_error(value: &str, expected: PackageReferenceError) {
        let error = resolve_package_reference("content.xml", value).unwrap_err();
        assert_eq!(error, expected);
        // ADR-0043 §6.3：這三種變體維持無條件 error。`EscapesRoot` 不再走
        // 本函式，故本 helper 只服務它們。
        assert_ne!(error, PackageReferenceError::EscapesRoot);
        let diagnostic = package_reference_error_diagnostic("content.xml", TEXT_NS, b"a");
        assert_eq!(diagnostic.code, ValidationCode::OdfPackageInvalid);
        assert_eq!(diagnostic.severity, ValidationSeverity::Error);
        assert_eq!(
            diagnostic.cause.as_deref(),
            Some("ODF_REFERENCE_PATH_INVALID")
        );
        assert_eq!(
            diagnostic.subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a")
        );
        assert!(!diagnostic.subject.as_deref().unwrap().contains(value));
    }

    #[test]
    fn adr0041_反斜線路徑維持error() {
        assert_unconditional_path_error(
            r"Pictures\missing.png",
            PackageReferenceError::InvalidCharacter,
        );
    }

    #[test]
    fn adr0041_nul路徑維持error() {
        assert_unconditional_path_error(
            "Pictures/missing\0.png",
            PackageReferenceError::InvalidCharacter,
        );
    }

    #[test]
    fn adr0041_開頭斜線路徑維持error() {
        assert_unconditional_path_error(
            "/Pictures/missing.png",
            PackageReferenceError::AbsolutePath,
        );
    }

    #[test]
    fn adr0041_冒號路徑組件維持error() {
        assert_unconditional_path_error(
            "Pictures/drive:missing.png",
            PackageReferenceError::ColonInComponent,
        );
    }

    /// ADR-0043 §6.1：逃出套件根＝外部參照，**且不分載體 actuate**。
    ///
    /// 兩個載體必須成對斷言。只測 `text:a`（`onRequest`）的話，
    /// 舊實作的 actuate 分級**也會通過** severity 那一項——
    /// 真正把新舊行為分開的是 `draw:image`（`onLoad`）那一側。
    fn assert_root_escape_is_external(prefix: &str, local: &str, expected_subject: &str) {
        let namespace = if prefix == "text" { TEXT_NS } else { DRAW_NS };
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(namespace).unwrap(),
            prefix,
            local,
            "../outside.bin",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfExternalReference);
        assert_eq!(diagnostics[0].category, ValidationCategory::Reference);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_REFERENCE_RELATIVE_EXTERNAL")
        );
        assert_eq!(diagnostics[0].subject.as_deref(), Some(expected_subject));
    }

    #[test]
    fn adr0043_onrequest逃出套件根為外部參照warning() {
        assert_root_escape_is_external(
            "text",
            "a",
            "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a",
        );
    }

    #[test]
    fn adr0043_onload逃出套件根同樣為外部參照warning() {
        // **本測試是 ADR-0043 的反回歸主張**：`draw:image` 的 actuate 在
        // schema 中固定為 `onLoad`，舊實作會判 error 並使整份文件 invalid。
        // 若日後有人把 `EscapesRoot` 接回 actuate 分級，只有這一條會失敗。
        assert_root_escape_is_external(
            "draw",
            "image",
            "{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}image",
        );
        assert_eq!(
            classify_xlink_element(DRAW_NS, b"image"),
            Some(XlinkActuate::OnLoad),
            "前提：draw:image 屬 onLoad 類，否則本測試無法區分新舊行為"
        );
    }

    #[test]
    fn adr0043_scheme外部參照帶絕對cause與subject() {
        let diagnostics = xlink_diagnostics(
            std::str::from_utf8(TEXT_NS).unwrap(),
            "text",
            "a",
            "https://example.invalid/a.pdf",
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, ValidationCode::OdfExternalReference);
        assert_eq!(diagnostics[0].severity, ValidationSeverity::Warning);
        assert_eq!(
            diagnostics[0].cause.as_deref(),
            Some("ODF_REFERENCE_ABSOLUTE_EXTERNAL"),
            "與相對外部參照必須可區分：文件單獨搬移後只有後者必斷"
        );
        assert_eq!(
            diagnostics[0].subject.as_deref(),
            Some("{urn:oasis:names:tc:opendocument:xmlns:text:1.0}a")
        );
        assert!(
            !diagnostics[0]
                .subject
                .as_deref()
                .unwrap()
                .contains("example.invalid"),
            "subject 是元素 expanded name，不得洩漏 href 的值"
        );
    }

    /// ADR-0059 §2.1：域 5 的內容嗅探**不看副檔名**。
    ///
    /// `manifest.rdf` 是「非 `.xml` 但為 XML」的真實案例——實測存在於
    /// 80/106 fixture 與 LibreOffice 26.2 新存文件中。
    #[test]
    fn adr0059_內容嗅探不看副檔名() {
        assert!(looks_like_xml(b"<?xml version=\"1.0\"?><rdf:RDF/>"));
        assert!(looks_like_xml(b"  \n\t<office:document-content/>"));
        // UTF-8 BOM 之後仍算。
        assert!(looks_like_xml(b"\xef\xbb\xbf<?xml version=\"1.0\"?>"));
        // 二進位不算——PNG／JPEG／字型只該付一個 head 的代價。
        assert!(!looks_like_xml(&[0x89, b'P', b'N', b'G', 0x0d]));
        assert!(!looks_like_xml(b"\xff\xd8\xff\xe0"));
        assert!(!looks_like_xml(b""));
        assert!(!looks_like_xml(b"   "));
        assert!(!looks_like_xml(b"not xml at all"));
    }

    /// **尚未放寬的域必須逐項等於 `STANDARD_PARTS`。**
    ///
    /// 這個測試是**放寬的閘**，不是整潔癖：任何一個仍在表內的域被改大，
    /// 本測試即失敗，迫使改動者去寫那個域自己的 ADR，
    /// 而不是靜默地一次放寬七個。
    ///
    /// 失敗時**不要改這個測試**——要改的是：確認該域的放寬有 ADR，
    /// 然後把該域自本表移除並在此註明它的 ADR 編號。
    ///
    /// **已放寬並移出本表者**：
    /// - 域 5（`xlink:href` 掃描）——**ADR-0059**，改為 `reference_scan_entries()`
    ///   （嗅探與 preflight 接受的 XML entry；五類具名排除見該函式的 doc）。
    #[test]
    fn 未放寬的掃描域逐項相等() {
        let domains: [(&str, [(XmlPart, &str); 5]); 6] = [
            ("PARTS_FOR_READING", PARTS_FOR_READING),
            ("PARTS_FOR_WELL_FORMEDNESS", PARTS_FOR_WELL_FORMEDNESS),
            ("PARTS_FOR_ALIEN_NAMESPACE", PARTS_FOR_ALIEN_NAMESPACE),
            (
                "PARTS_FOR_VERSION_DECLARATION",
                PARTS_FOR_VERSION_DECLARATION,
            ),
            ("PARTS_FOR_SCHEMA_VALIDATION", PARTS_FOR_SCHEMA_VALIDATION),
            ("PARTS_FOR_VERDICT_BUDGET", PARTS_FOR_VERDICT_BUDGET),
        ];
        for (name, domain) in domains {
            assert_eq!(
                domain, STANDARD_PARTS,
                "{name} 已被放寬——它需要自己的 ADR，且本測試須同批更新"
            );
        }
        assert_eq!(
            STANDARD_PARTS.len(),
            5,
            "五個標準 part 是 `spec/06` §2 pipeline 登錄的域"
        );
    }

    /// ADR-0058 §5.2 `T4`：**segment provenance**——來自 part 目錄前綴的段
    /// **不解碼**，來自 relative IRI 的段解碼。
    ///
    /// **ADR-0058 當時把本鍵限定在 unit 層，理由是掃描域凍結為五個標準 part
    /// ⇒ `d%x/sub.xml` 永不被掃。ADR-0059 解除了那個前提**：
    /// 該路徑現在端對端可行使，且實測行為正確
    /// （目標缺席 ⇒ `ODF_REFERENCE_MISSING`／`part: "d%x/sub.xml"`；
    /// 目標存在 ⇒ 零診斷）。端對端釘樁見
    /// `tests/host/test_reference_scan_domain.py` 的 `T4-e2e`。
    /// 本 unit 鍵保留——它比端對端更直接地釘住「前綴段不解碼」這一點。
    #[test]
    fn adr0058_t4_前綴段不解碼而iri段解碼() {
        // 前綴 `d%x` 是 Zip 檔名記法：字面 `%` 就是字面 `%`。
        // 整路徑解碼會把它變成無效序列而拒絕——本測試即為此而設。
        assert_eq!(
            resolve_package_reference("d%x/sub.xml", "img.png"),
            Ok(PackageReferenceTarget::Target("d%x/img.png".to_owned()))
        );
        // IRI 段解碼一次。
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a%20b.png"),
            Ok(PackageReferenceTarget::Target(
                "Pictures/a b.png".to_owned()
            ))
        );
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a%25b.png"),
            Ok(PackageReferenceTarget::Target(
                "Pictures/a%b.png".to_owned()
            ))
        );
        // 兩者同時出現：前綴保留、IRI 段解碼。
        assert_eq!(
            resolve_package_reference("d%x/sub.xml", "a%20b.png"),
            Ok(PackageReferenceTarget::Target("d%x/a b.png".to_owned()))
        );
    }

    /// ADR-0058 §5.2 `T5`：**先解析、後解碼**。
    ///
    /// RFC 3986 §2.4：「the components and subcomponents … must be parsed and
    /// separated before the percent-encoded octets within those components can be
    /// safely decoded, as otherwise the data may be mistaken for component
    /// delimiters」。`%2F` 解出的 `/` 是**資料 octet**，不是 delimiter——
    /// 本段已切分完畢，故只能拒絕，不得重新切分。
    ///
    /// 若實作改成「先解碼整條再切」，`a%2Fb.png` 會命中字面 entry `a/b.png`
    /// ——那正是本鍵要防的。
    #[test]
    fn adr0058_t5_解碼不得早於解析與切分() {
        assert_eq!(
            resolve_package_reference("content.xml", "a%2Fb.png"),
            Err(PackageReferenceError::PercentEncodingInvalid)
        );
        // `%2E%2E` 同理：解出的 `..` 不得導航。
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "%2E%2E/a.png"),
            Ok(PackageReferenceTarget::Target(
                "Object 1/../a.png".to_owned()
            )),
            "解出的 `..` 是資料，不是 dot-segment"
        );
        // 無效序列一律拒絕（RFC 3987 §3.1：`%` MUST NOT 被寬容前處理）。
        for href in ["a%.png", "a%zz.png", "a%2", "a%"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Err(PackageReferenceError::PercentEncodingInvalid),
                "{href}"
            );
        }
        // 解出 NUL 或反斜線亦拒絕。
        for href in ["a%00b", "a%5Cb"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Err(PackageReferenceError::PercentEncodingInvalid),
                "{href}"
            );
        }
    }

    /// ADR-0058 §3.5：三個零 diagnostic 情形**逐一具名**，且歸類以**解析結果**
    /// 而非字面形界定。
    ///
    /// 承重的一格是 `SelfDirectory`：`.` 在**非根 part** 上，舊實作回
    /// `Ok(Some("META-INF"))` 而落入 dangling 檢查 ⇒ error。
    #[test]
    fn adr0058_零診斷的三個情形逐一具名() {
        // 步驟 4：剝除後 path-empty ⇒ same-document。
        for href in ["#Frame1", "?x", "", "#"] {
            assert_eq!(
                resolve_package_reference("content.xml", href),
                Ok(PackageReferenceTarget::SameDocument),
                "{href}"
            );
        }
        // 步驟 12：空 buffer 即 package root。根 part 的 `.` 歸此，不歸 SelfDirectory。
        assert_eq!(
            resolve_package_reference("content.xml", "."),
            Ok(PackageReferenceTarget::PackageRoot)
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", ".."),
            Ok(PackageReferenceTarget::PackageRoot)
        );
        // 解析結果＝part 自身目錄。**舊實作在此回 dangling**（ADR-0058 §3.5）。
        assert_eq!(
            resolve_package_reference("META-INF/manifest.xml", "."),
            Ok(PackageReferenceTarget::SelfDirectory)
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "./"),
            Ok(PackageReferenceTarget::SelfDirectory)
        );
    }

    /// ADR-0058 §3.4：目錄目標的存在性以**子項前綴**判定，且必須比對
    /// `<target>/` 而非 `<target>`。
    ///
    /// ADR-0024 在 manifest 面踩過同一個坑：比對 `<target>` 會讓
    /// `Object 1x/a.png` 使 `Object 1` 看似存在。
    #[test]
    fn adr0058_目錄目標以子項前綴判定且不接受病態前綴() {
        let names: BTreeSet<String> = ["Object 1/content.xml".to_owned(), "mimetype".to_owned()]
            .into_iter()
            .collect();
        assert!(directory_target_present(&names, "Object 1"));
        assert!(!directory_target_present(&names, "Object 2"));

        let pathological: BTreeSet<String> = ["Object 1x/a.png".to_owned()].into_iter().collect();
        assert!(
            !directory_target_present(&pathological, "Object 1"),
            "同前綴的**檔案**不得使目錄看似存在"
        );

        // 根層 entry 不得被誤判為任何目錄的子項。
        let roots: BTreeSet<String> = ["mimetype".to_owned(), "META-INF/manifest.xml".to_owned()]
            .into_iter()
            .collect();
        assert!(!directory_target_present(&roots, "mime"));
        assert!(!directory_target_present(&roots, "META"));
        assert!(directory_target_present(&roots, "META-INF"));
    }

    #[test]
    fn validation_reference相對解析不允許逃逸() {
        assert_eq!(
            resolve_package_reference("content.xml", "Pictures/a.png"),
            Ok(PackageReferenceTarget::Target("Pictures/a.png".to_owned()))
        );
        assert_eq!(
            resolve_package_reference("Object 1/content.xml", "../a.png"),
            Ok(PackageReferenceTarget::Target("a.png".to_owned()))
        );
        assert_eq!(
            resolve_package_reference("content.xml", "../a.png"),
            Err(PackageReferenceError::EscapesRoot)
        );
    }

    #[test]
    fn validation_external_reference只標記不解析() {
        assert!(external_reference("https://example.invalid/a.png"));
        assert!(external_reference("//example.invalid/a.png"));
        assert!(!external_reference("Pictures/a.png#x"));
        assert!(!external_reference("#bookmark"));
    }

    /// ADR-0027：非 validate 路徑也要能得知是哪一道邊界。
    #[test]
    fn diagnose_package_error保留原始邊界碼於cause() {
        let error = PackageError::new(
            crate::Diagnostic::error("LIMIT_COMPRESSION_RATIO_EXCEEDED").part("Pictures/x.emf"),
        );
        let diagnostic = diagnose_package_error(&error);
        assert_eq!(
            diagnostic.code,
            ValidationCode::OdfValidationResourceLimit,
            "公開碼維持凍結"
        );
        assert_eq!(diagnostic.category, ValidationCategory::ResourceLimit);
        assert_eq!(diagnostic.part.as_deref(), Some("Pictures/x.emf"));
        assert_eq!(
            diagnostic.cause.as_deref(),
            Some("LIMIT_COMPRESSION_RATIO_EXCEEDED"),
            "具體邊界必須可辨識"
        );
        // 不同邊界必須可區分，否則等同沒帶
        let other = diagnose_package_error(&PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        assert_ne!(other.cause, diagnostic.cause);
    }

    /// ADR-0035 §2.5.1：`detail` 以單一 `:` 接在核心碼之後，且結果**不得**
    /// 超過 response schema 的 `maxLength: 128`。
    ///
    /// 超過會把一個「文件有問題」的診斷變成 tool failure——比沒有定位更糟。
    #[test]
    fn adr0035_cause以冒號接上定位且不超過schema上限() {
        let diagnostic = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE")
                .part("content.xml")
                .detail("draw:rect@draw:style-name"),
        ));
        let cause = diagnostic.cause.as_deref().expect("必須帶 cause");
        assert_eq!(
            cause,
            "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"
        );
        // 消費端的還原方式：以第一個 `:` 切分。
        let (code, locator) = cause.split_once(':').expect("文法為 <碼>:<定位>");
        assert_eq!(code, "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE");
        assert_eq!(locator, "draw:rect@draw:style-name");

        // 巢狀（repair 把被吞掉的投影碼連同定位帶出）——逐層切分。
        let nested = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("REPAIR_POSTCONDITION_PROJECTION_FAILED")
                .detail("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"),
        ));
        let nested_cause = nested.cause.as_deref().unwrap();
        assert!(
            nested_cause.chars().count() <= MAX_CAUSE_CHARS,
            "{nested_cause}"
        );
        let (outer, rest) = nested_cause.split_once(':').unwrap();
        assert_eq!(outer, "REPAIR_POSTCONDITION_PROJECTION_FAILED");
        assert_eq!(
            rest,
            "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:draw:rect@draw:style-name"
        );

        // 極端定位（未映射 namespace 以 `{uri}local` 全形式出現）必須被截斷，
        // 且核心碼完整保留。
        let long = diagnose_package_error(&PackageError::new(
            crate::Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE").detail(format!(
                "{{{}}}element@{{{}}}attribute",
                "http://example.invalid/".repeat(6),
                "http://example.invalid/".repeat(6)
            )),
        ));
        let long_cause = long.cause.as_deref().unwrap();
        assert_eq!(long_cause.chars().count(), MAX_CAUSE_CHARS);
        assert!(long_cause.starts_with("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE:"));
        assert!(long_cause.ends_with('…'), "截斷須可辨識");
    }

    #[test]
    fn validation_resource與文件錯誤不冒充() {
        let resource = package_error_diagnostic(PackageError::code("LIMIT_ENTRY_SIZE_EXCEEDED"));
        assert_eq!(resource.code, ValidationCode::OdfValidationResourceLimit);
        assert_eq!(resource.category, ValidationCategory::ResourceLimit);
        let xml = package_error_diagnostic(PackageError::code("XML_DTD_FORBIDDEN"));
        assert_eq!(xml.code, ValidationCode::OdfXmlMalformed);
        assert_eq!(xml.category, ValidationCategory::Xml);
    }

    #[test]
    fn validation_package_正式odf14最小odt通過() {
        let bytes = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        let response = validate_package(
            &mut Cursor::new(bytes.as_slice()),
            Path::new(REPOSITORY_ROOT),
            ValidationProfile::StrictOdf,
            Some(OdfVersion::V1_4),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        assert!(response.ok, "{:?}", response.diagnostics);
        let report = response.report.unwrap();
        assert!(report.valid, "{:?}", report.diagnostics);
        assert!(report.schema_valid);
        assert_eq!(report.validated_parts.len(), 5);
    }

    #[test]
    fn validation_inspect只讀版本摘要不執行schema裁決() {
        let bytes = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
    }

    /// ADR-0090 R-1 取代 ADR-0045 的「content 缺席回退 styles」：本 fixture 無 `content.xml`，
    /// 路由讀 `meta.xml`（宣告 1.4）。`styles.xml` 不在部序內。
    #[test]
    fn adr0090_版本摘要在content缺席時依部序讀meta() {
        let bytes = include_bytes!(
            "../../../fixtures/package-crosschecks/REQUIRED-CONTENT-MISSING.odt"
        );
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
    }

    /// ADR-0090 R-1／R-4 取代 ADR-0045 的「content malformed 不得回退 styles」：
    /// `content.xml` 雖 malformed，但 `meta.xml` 存在且在部序之前，故路由不碰 `content.xml`；
    /// 該 malformed 由 `validate` 之域 2 回報（此處另斷言）。
    #[test]
    fn adr0090_content_malformed不影響部序在前的meta路由() {
        let bytes = include_bytes!(
            "../../../fixtures/resource-failures/fixtures/TRUNCATED-XML.odt"
        );
        let version = detect_content_odf_version(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(version, "1.4");
        let response = validate_package(
            &mut Cursor::new(bytes.as_slice()),
            Path::new(REPOSITORY_ROOT),
            ValidationProfile::StrictOdf,
            None,
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        );
        let report = response.report.expect("validate completes");
        assert_eq!(report.odf_version, "1.4", "路由值不受 content.xml malformed 影響");
        assert!(
            report.diagnostics.iter().any(|d| d.code == ValidationCode::OdfXmlMalformed),
            "content.xml 的 malformed 由域 2 回報：{:?}",
            report.diagnostics
        );
    }

    fn collect_odf_fixtures(root: &Path, fixtures: &mut Vec<std::path::PathBuf>) {
        let mut entries = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect_odf_fixtures(&path, fixtures);
            } else if matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("odt" | "ods" | "odp")
            ) {
                fixtures.push(path);
            }
        }
    }

    #[test]
    fn adr0046_validate對全部fixture永不發射source_part_absent() {
        let mut fixtures = Vec::new();
        collect_odf_fixtures(&Path::new(REPOSITORY_ROOT).join("fixtures"), &mut fixtures);
        assert!(!fixtures.is_empty(), "fixture 母體不得為空");

        for path in fixtures {
            let mut source = std::fs::File::open(&path).unwrap();
            let response = validate_package(
                &mut source,
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                None,
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            let diagnostics = response.diagnostics.iter().chain(
                response
                    .report
                    .iter()
                    .flat_map(|report| report.diagnostics.iter()),
            );
            assert!(
                diagnostics
                    .into_iter()
                    .all(|diagnostic| diagnostic.code != ValidationCode::OdfSourcePartAbsent),
                "validate_package() 不得發射 action 層詞彙：{}",
                path.display()
            );
        }
    }

    #[test]
    fn validation_resource_五個package_boundary與limit加一() {
        let bytes = include_bytes!("../../../fixtures/phase3/corpus/P3-ODT-1.4.odt");
        let baseline = inspect_package(
            &mut Cursor::new(bytes.as_slice()),
            &ResourceLimits::default(),
            &ExecutionControl::default(),
        )
        .unwrap();
        let max_entry = baseline
            .entries
            .iter()
            .map(|entry| entry.uncompressed_bytes)
            .max()
            .unwrap();
        let max_ratio = baseline
            .entries
            .iter()
            .filter(|entry| entry.uncompressed_bytes != 0 && entry.compressed_bytes != 0)
            .map(|entry| entry.uncompressed_bytes.div_ceil(entry.compressed_bytes))
            .max()
            .unwrap();

        let mut pairs = Vec::new();
        let mut exact = ResourceLimits::default();
        exact.max_source_bytes = bytes.len() as u64;
        let mut exceeded = exact;
        exceeded.max_source_bytes -= 1;
        pairs.push(("sourceBytes", exact, exceeded));

        let mut exact = ResourceLimits::default();
        exact.max_entries = baseline.entries.len() as u64;
        let mut exceeded = exact;
        exceeded.max_entries -= 1;
        pairs.push(("entryCount", exact, exceeded));

        let mut exact = ResourceLimits::default();
        exact.max_entry_uncompressed_bytes = max_entry;
        let mut exceeded = exact;
        exceeded.max_entry_uncompressed_bytes -= 1;
        pairs.push(("entryBytes", exact, exceeded));

        let mut exact = ResourceLimits::default();
        exact.max_total_uncompressed_bytes = baseline.actual_total_uncompressed_bytes;
        let mut exceeded = exact;
        exceeded.max_total_uncompressed_bytes -= 1;
        pairs.push(("totalBytes", exact, exceeded));

        let mut exact = ResourceLimits::default();
        exact.max_compression_ratio = max_ratio;
        let mut exceeded = exact;
        exceeded.max_compression_ratio -= 1;
        pairs.push(("compressionRatio", exact, exceeded));

        let mut rows = Vec::new();
        for (id, exact, exceeded) in pairs {
            let at_limit = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &exact,
                &ExecutionControl::for_limits(&exact),
            );
            assert!(at_limit.ok, "{id}: {:?}", at_limit.diagnostics);
            assert!(at_limit.report.unwrap().valid, "{id}");

            let limit_plus_one = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &exceeded,
                &ExecutionControl::for_limits(&exceeded),
            );
            assert!(limit_plus_one.tool_failure, "{id}");
            assert_eq!(
                limit_plus_one.diagnostics[0].code,
                ValidationCode::OdfValidationResourceLimit,
                "{id}"
            );
            rows.push(serde_json::json!({
                "id": id,
                "atLimit": "COMPLETED_VALID",
                "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT",
            }));
        }
        println!(
            "P3_RESOURCE_PACKAGE_BOUNDARIES_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "cases": rows,
            })
        );
    }

    #[test]
    fn validation_failure_panic與adapter_internal都不冒充文件invalid() {
        let panic = adapter_action::<()>(|| panic!("controlled test panic")).unwrap_err();
        assert_eq!(panic.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(panic.category, ValidationCategory::ToolFailure);
        assert_eq!(panic.cause.as_deref(), Some("VALIDATOR_PANIC"));

        let catalog = SchemaCatalog::load_from_repository_root(REPOSITORY_ROOT).unwrap();
        let schema = catalog
            .compile(OdfVersion::V1_4, odf_relaxng::SchemaRole::Document)
            .unwrap();
        let internal =
            adapter_action(|| schema.validate(XmlPart::Manifest, "<root/>")).unwrap_err();
        assert_eq!(internal.code, ValidationCode::OdfValidatorFailure);
        assert_eq!(internal.category, ValidationCategory::ToolFailure);
        let response = ValidationResponse::tool_failure(vec![internal]);
        assert!(!response.ok);
        assert!(response.tool_failure);
        assert!(response.report.is_none());
    }

    #[test]
    fn validation_security_truncated_dtd_xxe與取消分類固定() {
        let root = Path::new(RESOURCE_FIXTURE_ROOT);
        let spec: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("fixtures/fixture-spec.json")).unwrap(),
        )
        .unwrap();
        let mut rows = Vec::new();
        for case in spec["cases"].as_array().unwrap() {
            let bytes = std::fs::read(root.join(case["path"].as_str().unwrap())).unwrap();
            let before = Sha256::digest(&bytes);
            let response = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            );
            assert!(response.ok, "{}", case["id"]);
            assert!(!response.tool_failure, "{}", case["id"]);
            let report = response.report.unwrap();
            assert!(!report.valid, "{}", case["id"]);
            assert!(report.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == ValidationCode::OdfXmlMalformed
                    && diagnostic.category == ValidationCategory::Xml
            }));
            assert_eq!(before.as_slice(), Sha256::digest(&bytes).as_slice());
            rows.push(serde_json::json!({
                "id": case["id"],
                "code": "ODF_XML_MALFORMED",
                "toolFailure": false,
                "sourceUnchanged": true,
            }));
        }

        let bytes = include_bytes!("../../../fixtures/phase3/corpus/P3-ODT-1.4.odt");
        let limits = ResourceLimits::default();
        let controls = {
            let cancelled = ExecutionControl::for_limits(&limits);
            cancelled
                .cancellation_handle()
                .store(true, std::sync::atomic::Ordering::Release);
            [
                ("CANCELLED", cancelled),
                ("DEADLINE", ExecutionControl::new(std::time::Duration::ZERO)),
            ]
        };
        for (id, control) in controls {
            let response = validate_package(
                &mut Cursor::new(bytes.as_slice()),
                Path::new(REPOSITORY_ROOT),
                ValidationProfile::StrictOdf,
                Some(OdfVersion::V1_4),
                &limits,
                &control,
            );
            assert!(response.tool_failure, "{id}");
            assert!(response.report.is_none(), "{id}");
            assert_eq!(
                response.diagnostics[0].code,
                ValidationCode::OdfValidationResourceLimit,
                "{id}"
            );
            rows.push(serde_json::json!({
                "id": id,
                "code": "ODF_VALIDATION_RESOURCE_LIMIT",
                "toolFailure": true,
                "sourceUnchanged": true,
            }));
        }
        println!(
            "P3_RESOURCE_FAILURES_JSON={}",
            serde_json::json!({"schemaVersion": 1, "cases": rows})
        );
    }

    #[test]
    fn validation_profile_alien允許與不允許位置不改strict_verdict() {
        let root = Path::new(ALIEN_FIXTURE_ROOT);
        let spec: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("fixtures/fixture-spec.json")).unwrap(),
        )
        .unwrap();
        let mut rows = Vec::new();
        for case in spec["cases"].as_array().unwrap() {
            let bytes = std::fs::read(root.join(case["path"].as_str().unwrap())).unwrap();
            let expected_valid = case["expectedSchemaVerdict"] == "VALID";
            let mut observed = Vec::new();
            for profile in [
                ValidationProfile::StrictOdf,
                ValidationProfile::PreservationLab,
            ] {
                let response = validate_package(
                    &mut Cursor::new(bytes.as_slice()),
                    Path::new(REPOSITORY_ROOT),
                    profile,
                    Some(OdfVersion::V1_4),
                    &ResourceLimits::default(),
                    &ExecutionControl::default(),
                );
                assert!(response.ok);
                let report = response.report.unwrap();
                assert_eq!(report.schema_valid, expected_valid, "{}", case["id"]);
                assert_eq!(report.valid, expected_valid, "{}", case["id"]);
                let expected_assertion = match profile {
                    ValidationProfile::StrictOdf | ValidationProfile::ExtendedOdf => None,
                    ValidationProfile::PreservationLab => Some(true),
                };
                assert_eq!(
                    report.preservation_assertions_passed, expected_assertion,
                    "{}",
                    case["id"]
                );
                observed.push(serde_json::json!({
                    "profile": profile.as_str(),
                    "schemaValid": report.schema_valid,
                    "valid": report.valid,
                    "preservationAssertionsPassed": report.preservation_assertions_passed,
                    "sourceSha256": report.source_sha256,
                }));
            }
            rows.push(serde_json::json!({"id": case["id"], "profiles": observed}));
        }
        println!(
            "P3_ALIEN_PROFILE_JSON={}",
            serde_json::json!({"schemaVersion": 1, "cases": rows})
        );
    }
}

#[cfg(test)]
mod adr0090_prototype {
    // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認，含大寫 ASCII，故不改名。
    #![allow(non_snake_case)]
    use super::*;
    #[test]
    fn adr0090_core_parse_version受理集合等於ALL() {
        for v in OdfVersion::ALL { assert_eq!(parse_version(v.as_str()), Some(*v)); }
        for bad in ["1.0", "1.5", "", "1.4 "] { assert_eq!(parse_version(bad), None, "{bad:?}"); }
    }
}

#[cfg(test)]
mod adr0090_prototype_r3 {
    // 判準 4 之測試名由 ADR-0090 §4.4 以 grep 錨點指認，含大寫 ASCII，故不改名。
    #![allow(non_snake_case)]
    use super::*;
    use std::io::{Cursor, Write as _};

    /// T-0090-5: the core detector rejects every non-member value with `ODF_VERSION_UNSUPPORTED`
    /// and with no other code. The value is written into every part that declares one, so the
    /// assertion holds whichever part the routing rule reads.
    #[test]
    fn adr0090_core_detect對非成員值回ODF_VERSION_UNSUPPORTED() {
        let base = include_bytes!("../../../fixtures/corpus/CORPUS-ODT-MIN.odt");
        for value in ["1.5", "", " 1.4 ", "1.0"] {
            let package = rewrite_versions(base, value);
            let err = detect_content_odf_version(
                &mut Cursor::new(package.as_slice()),
                &ResourceLimits::default(),
                &ExecutionControl::default(),
            )
            .expect_err(&format!("{value:?} must be rejected"));
            assert_eq!(err.diagnostic().code, "ODF_VERSION_UNSUPPORTED", "{value:?}: wrong code");
        }
        let package = rewrite_versions(base, "1.2");
        assert_eq!(
            detect_content_odf_version(&mut Cursor::new(package.as_slice()), &ResourceLimits::default(), &ExecutionControl::default()).unwrap(),
            "1.2",
            "green control: a member value routes"
        );
    }

    fn rewrite_versions(base: &[u8], value: &str) -> Vec<u8> {
        use zip::write::{SimpleFileOptions, ZipWriter};
        let mut archive = zip::ZipArchive::new(Cursor::new(base)).unwrap();
        let mut out = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            let name = entry.name().to_owned();
            if name.ends_with('/') {
                continue;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            if matches!(name.as_str(), "content.xml" | "styles.xml" | "meta.xml" | "settings.xml") {
                let text = String::from_utf8(bytes).unwrap();
                bytes = text.replacen("office:version=\"1.4\"", &format!("office:version=\"{value}\""), 1).into_bytes();
            }
            let options = if name == "mimetype" {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
            } else {
                SimpleFileOptions::default()
            };
            out.start_file(name, options).unwrap();
            out.write_all(&bytes).unwrap();
        }
        out.finish().unwrap().into_inner()
    }
}
