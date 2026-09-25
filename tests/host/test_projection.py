# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for `project`.

The focus is **producer to consumer, end to end**: the addresses and style
names a projection produces must be usable directly as input to
`set_style_properties` and commit successfully, while tampering with either
one gets blocked by a precondition. This is the whole reason the projection
exists: the model must only ever pick from the projection.
"""
import hashlib
import io
import os
import pathlib
import re
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
STYLE_CORPUS = ROOT / "fixtures/styles/corpus"
OPERATIONS_CORPUS = ROOT / "fixtures/operations/corpus"
PROJECTION_FIXTURES = ROOT / "fixtures/projection"

NS_STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
NS_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
NS_FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"

# Reuses the request schema's paragraphPath and stylePropertyKey patterns.
ADDRESS_PATTERN = re.compile(r"^[0-9]{1,4}(/[0-9]{1,4}){0,15}$")
PROPERTY_KEY_PATTERN = re.compile(
    r"^style:[a-z-]+-properties/[a-z][a-z0-9]*:[a-zA-Z][a-zA-Z0-9-]*$"
)
# Well-formed, but `none` is not in the projection's prefix table, so it names no
# projected property anywhere: filtering on it returns the skeleton.
SKELETON_PROPERTY_KEY = "style:text-properties/none:none"
SEMANTIC_NAME_PATTERN = re.compile("^[^\\x00-\\x1f\\x7f/:@*\\[\\]<>\"'\\\\]+$")

FIXTURES = (
    "STYLES-ODT-AUTOMATIC.odt",
    "STYLES-ODT-CONVERTED-LIKE.odt",
    "STYLES-ODT-STYLE-CHAIN.odt",
)


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rewrite_package(
    source: pathlib.Path, target: pathlib.Path, replacements: dict[str, tuple[bytes, bytes]]
) -> None:
    """Copy a synthetic package while applying one byte replacement per named part."""
    with zipfile.ZipFile(source) as input_archive, zipfile.ZipFile(target, "w") as output:
        for info in input_archive.infolist():
            payload = input_archive.read(info.filename)
            if info.filename in replacements:
                old, new = replacements[info.filename]
                self_count = payload.count(old)
                if self_count == 0:
                    raise AssertionError(f"{info.filename} does not contain {old!r}")
                payload = payload.replace(old, new)
            output.writestr(info, payload, compress_type=info.compress_type)


class ProjectionProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-projection-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, source: pathlib.Path) -> str:
        shutil.copyfile(source, self.workspace / source.name)
        return sha256(self.workspace / source.name)

    def project_request(
        self, fixture: str, source_sha256: str, request_id: str, offset: int | None = None
    ) -> dict:
        options: dict = {} if offset is None else {"offset": offset}
        return {
            "protocolVersion": 1,
            "requestId": request_id,
            "action": "project",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "options": options,
        }

    def project(self, fixture: str, request_id: str = "projection-1") -> dict:
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        result = self.host.invoke(self.project_request(fixture, source_sha256, request_id))
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "success")
        self.assertEqual(result.response["action"], "project")
        return result.response

    def test_projection_is_deterministic_for_the_same_input(self) -> None:
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                first = self.project(fixture, "projection-a")
                second = self.project(fixture, "projection-b")
                self.assertEqual(first["result"], second["result"])
                # Matching source fingerprints mean the bytes the addresses
                # are bound to are unchanged.
                self.assertEqual(first["source"]["sha256"], second["source"]["sha256"])

    def test_projection_shape_matches_the_contract_and_writes_no_files(self) -> None:
        before = sorted(path.name for path in self.workspace.iterdir())
        response = self.project("STYLES-ODT-CONVERTED-LIKE.odt")
        result = response["result"]
        self.assertEqual(result["kind"], "project")
        self.assertEqual(result["documentFamily"], "text")
        # nodeCount is the document's total; this window's count is
        # reported by window.
        self.assertEqual(result["window"]["offset"], 0)
        self.assertEqual(result["window"]["returnedNodeCount"], len(result["nodes"]))
        self.assertIsNone(result["window"]["nextOffset"], "a small document should be fully returned in a single window")
        self.assertEqual(result["stats"]["nodeCount"], len(result["nodes"]))
        self.assertGreater(result["stats"]["projectionBytes"], 0)
        # Read-only: the workspace only gained the staged source file, with
        # no output or leftovers.
        after = sorted(path.name for path in self.workspace.iterdir())
        self.assertEqual(after, sorted(before + ["STYLES-ODT-CONVERTED-LIKE.odt"]))
        self.assertEqual(
            [name for name in after if name.startswith(".")], [], "must not leave any staging leftovers"
        )

    def test_addresses_style_names_and_property_keys_are_all_consumer_acceptable_shapes(self) -> None:
        """Re-confirms the type guarantee on the host side."""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                result = self.project(fixture)["result"]
                for node in result["nodes"]:
                    self.assertRegex(node["address"], ADDRESS_PATTERN)
                    if node["styleName"] is not None:
                        self.assertRegex(node["styleName"], SEMANTIC_NAME_PATTERN)
                    keys = [item["propertyKey"] for item in node["computedProperties"]]
                    for key in keys:
                        self.assertRegex(key, PROPERTY_KEY_PATTERN)
                    self.assertEqual(keys, sorted(keys), "properties must be in lexicographic order by key")
                    if node["kind"] in ("frame", "table"):
                        self.assertIsNone(node["styleName"])
                        self.assertEqual(node["computedProperties"], [])

    def first_paragraph_node(self, result: dict) -> dict:
        for node in result["nodes"]:
            if node["kind"] == "paragraph" and node["styleName"] is not None:
                return node
        self.fail("the projection has no paragraph node with a style")

    def set_style_request(
        self,
        fixture: str,
        source_sha256: str,
        address: str,
        expected_style_name: str,
        mode: str,
        plan_sha256: str | None = None,
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"projection-consume-{mode}",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [
                {
                    "name": "set_style_properties",
                    "operationVersion": 8,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "paragraph-path",
                        "anchor": address,
                    },
                    "arguments": {
                        "styleProperties": [
                            {"propertyKey": "style:paragraph-properties/fo:text-align", "propertyValue": "center"}
                        ],
                    },
                    "preconditions": {"expectedStyleName": expected_style_name},
                }
            ],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode,
            },
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def test_an_address_the_projection_produces_can_be_fed_directly_to_a_style_operation_and_committed(self) -> None:
        """Producer to consumer, end to end."""
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-consume")
        )
        self.assertEqual(projection.exit_code, 0, projection.response)
        node = self.first_paragraph_node(projection.response["result"])
        address = node["address"]
        style_name = node["styleName"]

        plan = self.host.invoke(
            self.set_style_request(fixture, source_sha256, address, style_name, "plan")
        )
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.set_style_request(
                fixture,
                source_sha256,
                address,
                style_name,
                "commit",
                plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["kind"], "apply")

        # The target node actually receives the intended change, and the source is untouched.
        output = self.workspace / "output/result.odt"
        with zipfile.ZipFile(output) as archive:
            content = ET.parse(io.BytesIO(archive.read("content.xml"))).getroot()
        applied = [
            child.get(f"{{{NS_FO}}}text-align")
            for style in content.iter(f"{{{NS_STYLE}}}style")
            for child in style
            if child.tag == f"{{{NS_STYLE}}}paragraph-properties"
        ]
        self.assertIn("center", applied)
        self.assertEqual(sha256(self.workspace / fixture), source_sha256)

    def test_tampering_with_the_projected_style_name_is_blocked_by_a_precondition(self) -> None:
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-tamper")
        )
        node = self.first_paragraph_node(projection.response["result"])

        tampered = self.host.invoke(
            self.set_style_request(
                fixture, source_sha256, node["address"], "NotTheProjectedStyle", "plan"
            )
        )
        self.assertNotEqual(tampered.exit_code, 0, tampered.response)
        self.assertFalse((self.workspace / "output/result.odt").exists())

    def test_tampering_with_the_projected_address_is_rejected(self) -> None:
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-address")
        )
        node = self.first_paragraph_node(projection.response["result"])

        tampered = self.host.invoke(
            self.set_style_request(
                fixture, source_sha256, "9999", node["styleName"], "plan"
            )
        )
        self.assertNotEqual(tampered.exit_code, 0, tampered.response)
        self.assertFalse((self.workspace / "output/result.odt").exists())

    def test_non_text_family_documents_are_rejected_fail_closed(self) -> None:
        for fixture in ("OPERATIONS-ODS-MIN.ods",):
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(OPERATIONS_CORPUS / fixture)
                result = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-family")
                )
                self.assertNotEqual(result.exit_code, 0, result.response)
                self.assertEqual(result.response["status"], "error")

    def test_synthetic_presentations_project_and_keep_frame_inheritance(self) -> None:
        for fixture in ("SYN-PRESENTATION-SHAPE.odp", "SYN-PRESENTATION-FRAME-STYLE.odp"):
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
                response = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-presentation")
                )
                self.assertEqual(response.exit_code, 0, response.response)
                result = response.response["result"]
                self.assertEqual(result["documentFamily"], "presentation")
                paragraph = next(node for node in result["nodes"] if node["kind"] == "paragraph")
                self.assertTrue(paragraph["computedProperties"])

    def test_presentation_body_wins_over_a_nested_text_decoy(self) -> None:
        fixture = "SYN-PRESENTATION-NESTED-TEXT-DECOY.odp"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        response = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-nested-text-decoy")
        )
        self.assertEqual(response.exit_code, 0, response.response)
        result = response.response["result"]
        self.assertEqual(result["documentFamily"], "presentation")
        paragraphs = [node for node in result["nodes"] if node["kind"] == "paragraph"]
        self.assertEqual([node["styleName"] for node in paragraphs], ["Real"])

    def test_presentation_table_cell_defaults_follow_inheritance_rules(self) -> None:
        fixture = "SYN-PRESENTATION-CELL-DEFAULTS.odp"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        response = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-cell-defaults")
        )
        self.assertEqual(response.exit_code, 0, response.response)
        cells = [
            (node["kind"], node["excerpt"], node["styleName"])
            for node in response.response["result"]["nodes"]
            if node["kind"] in ("table-cell", "covered-table-cell")
        ]
        self.assertEqual(
            cells,
            [
                ("table-cell", "row", "Row"),
                ("covered-table-cell", "", None),
                ("table-cell", "own", "Own"),
                ("covered-table-cell", "", None),
                ("table-cell", "column-b", "ColB"),
                ("table-cell", "reset-column-a", "ColA"),
                ("table-cell", "row-beats-column", "Row"),
            ],
        )

        inherited = next(
            node
            for node in response.response["result"]["nodes"]
            if node["kind"] == "table-cell" and node["excerpt"] == "row"
        )
        self.assertTrue(inherited["computedProperties"])

    def test_presentation_empty_style_references_match_absent_attributes(self) -> None:
        fixture = "SYN-PRESENTATION-EMPTY-STYLE-REFERENCES.odp"
        source = PROJECTION_FIXTURES / fixture
        source_sha256 = self.stage(source)
        with_empty = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-empty-references")
        )
        self.assertEqual(with_empty.exit_code, 0, with_empty.response)

        stripped = self.workspace / "empty-references-stripped.odp"
        empty_attributes = (
            b' table:style-name=""',
            b' text:style-name=""',
            b' text:cond-style-name=""',
            b' text:visited-style-name=""',
            b' table:paragraph-style-name=""',
            b' style:register-truth-ref-style-name=""',
            b' table:default-cell-style-name=""',
        )
        with zipfile.ZipFile(source) as input_archive, zipfile.ZipFile(stripped, "w") as output:
            removed = 0
            for info in input_archive.infolist():
                payload = input_archive.read(info.filename)
                if info.filename in ("content.xml", "styles.xml"):
                    for attribute in empty_attributes:
                        removed += payload.count(attribute)
                        payload = payload.replace(attribute, b"")
                output.writestr(info, payload, compress_type=info.compress_type)
        self.assertEqual(removed, 10)
        stripped_result = self.host.invoke(
            self.project_request(
                stripped.name,
                sha256(stripped),
                "projection-empty-references-stripped",
            )
        )
        self.assertEqual(stripped_result.exit_code, 0, stripped_result.response)
        self.assertEqual(with_empty.response["result"], stripped_result.response["result"])

        nodes = with_empty.response["result"]["nodes"]
        empty_named = [
            node
            for node in nodes
            if node["kind"] in ("paragraph", "table", "covered-table-cell")
            and node["excerpt"] != "list reset"
        ]
        self.assertTrue(empty_named)
        self.assertTrue(all(node["styleName"] is None for node in empty_named))

    def test_text_document_keeps_empty_style_reference_refusal(self) -> None:
        source = PROJECTION_FIXTURES / "SYN-PRESENTATION-EMPTY-STYLE-REFERENCES.odp"
        intermediate = self.workspace / "SYN-TEXT-EMPTY-STYLE-REFERENCES-DEFAULTS.odt"
        target = self.workspace / "SYN-TEXT-EMPTY-STYLE-REFERENCES.odt"
        presentation_mime = b"application/vnd.oasis.opendocument.presentation"
        text_mime = b"application/vnd.oasis.opendocument.text"
        rewrite_package(
            source,
            intermediate,
            {
                "mimetype": (presentation_mime, text_mime),
                "META-INF/manifest.xml": (presentation_mime, text_mime),
                "content.xml": (b"office:presentation", b"office:text"),
            },
        )
        rewrite_package(
            intermediate,
            target,
            {"content.xml": (b' table:default-cell-style-name=""', b"")},
        )
        response = self.host.invoke(
            self.project_request(target.name, sha256(target), "projection-text-empty-reference")
        )
        self.assertNotEqual(response.exit_code, 0, response.response)
        self.assertEqual(response.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED")
        self.assertEqual(
            response.response["error"]["message"],
            "The source contains a style name the projection cannot represent",
        )

    def test_presentation_empty_list_style_name_keeps_meaning(self) -> None:
        fixture = "SYN-PRESENTATION-EMPTY-STYLE-REFERENCES.odp"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        response = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-empty-list-style")
        )
        self.assertEqual(response.exit_code, 0, response.response)
        paragraph = next(
            node
            for node in response.response["result"]["nodes"]
            if node["kind"] == "paragraph" and node["excerpt"] == "list reset"
        )
        self.assertEqual(paragraph["effectiveIndents"]["marginLeft"]["pt"], 28.35)
        self.assertIsNone(paragraph["effectiveIndents"]["marginLeft"].get("unresolved"))

    def test_the_previous_presentation_default_fixture_now_projects(self) -> None:
        fixture = "SYN-PRESENTATION-DEFAULT-CELL-REFUSAL.odp"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        response = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-cell-default")
        )
        self.assertEqual(response.exit_code, 0, response.response)
        cell = next(
            node
            for node in response.response["result"]["nodes"]
            if node["kind"] == "table-cell"
        )
        self.assertEqual(cell["styleName"], "Cell")

    def test_synthetic_presentation_refusals_keep_their_public_messages(self) -> None:
        cases = (
            (
                "SYN-PRESENTATION-DRAWING-PAGE-REFUSAL.odp",
                "The projection does not support drawing-page text or paragraph properties",
            ),
            (
                "SYN-PRESENTATION-CARRIED-ROW-DEFAULT.odp",
                "The projection does not support an unstyled cell after a carried row default",
            ),
        )
        for fixture, message in cases:
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
                response = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-refusal")
                )
                self.assertNotEqual(response.exit_code, 0, response.response)
                self.assertEqual(response.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED")
                self.assertEqual(response.response["error"]["message"], message)

    def collect_windows(self, fixture: str, source_sha256: str) -> list[dict]:
        """Loop over windows until nextOffset is null."""
        nodes: list[dict] = []
        offset = 0
        seen_offsets = []
        while True:
            result = self.host.invoke(
                self.project_request(fixture, source_sha256, "projection-window", offset)
            )
            self.assertEqual(result.exit_code, 0, result.response)
            projection = result.response["result"]
            window = projection["window"]
            self.assertEqual(window["offset"], offset)
            self.assertEqual(window["returnedNodeCount"], len(projection["nodes"]))
            seen_offsets.append(offset)
            nodes.extend(projection["nodes"])
            if window["nextOffset"] is None:
                self.assertEqual(len(nodes), projection["stats"]["nodeCount"])
                return nodes
            self.assertGreater(window["nextOffset"], offset, "nextOffset must advance")
            offset = window["nextOffset"]
            self.assertLess(len(seen_offsets), 200, "windows did not converge")

    def test_concatenating_windows_equals_a_single_full_projection(self) -> None:
        """Host-side re-verification (this corpus is fully returned in a single window)."""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(STYLE_CORPUS / fixture)
                single = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-single")
                )
                self.assertEqual(single.exit_code, 0, single.response)
                self.assertEqual(
                    self.collect_windows(fixture, source_sha256),
                    single.response["result"]["nodes"],
                )

    def test_an_offset_past_the_total_node_count_returns_an_empty_window(self) -> None:
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        result = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-past-end", 9999)
        )
        self.assertEqual(result.exit_code, 0, result.response)
        projection = result.response["result"]
        self.assertEqual(projection["nodes"], [])
        self.assertEqual(projection["window"]["returnedNodeCount"], 0)
        self.assertIsNone(projection["window"]["nextOffset"])
        # The total is still reported faithfully, so the caller cannot mistake the document for empty.
        self.assertGreater(projection["stats"]["nodeCount"], 0)

    def test_addresses_and_property_keys_narrow_the_projection(self) -> None:
        fixture = "STYLES-ODT-CONVERTED-LIKE.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        full = self.host.invoke(self.project_request(fixture, source_sha256, "projection-full"))
        self.assertEqual(full.exit_code, 0, full.response)
        nodes = full.response["result"]["nodes"]
        styled = [node for node in nodes if node["computedProperties"]]
        self.assertGreaterEqual(len(styled), 2)
        first, last = styled[0], styled[-1]
        key = first["computedProperties"][0]["propertyKey"]

        request = self.project_request(fixture, source_sha256, "projection-filtered")
        request["options"] = {"addresses": [last["address"], first["address"]], "propertyKeys": [key]}
        filtered = self.host.invoke(request)
        self.assertEqual(filtered.exit_code, 0, filtered.response)
        result = filtered.response["result"]
        # Document order, not request order.
        self.assertEqual([node["address"] for node in result["nodes"]], [first["address"], last["address"]])
        for node in result["nodes"]:
            original = next(item for item in nodes if item["address"] == node["address"])
            self.assertEqual(
                node["computedProperties"],
                [item for item in original["computedProperties"] if item["propertyKey"] == key],
            )
            self.assertEqual(node.get("effectiveIndents"), original.get("effectiveIndents"))
        self.assertEqual(result["window"]["returnedNodeCount"], 2)
        self.assertEqual(result["stats"]["nodeCount"], len(nodes))

        table_request = self.project_request(fixture, source_sha256, "projection-filtered-table")
        table_request["options"] = {
            "addresses": [last["address"], first["address"]],
            "propertyKeys": [key],
            "offset": 0,
            "propertyEncoding": "table",
        }
        encoded = self.host.invoke(table_request)
        self.assertEqual(encoded.exit_code, 0, encoded.response)
        encoded_result = encoded.response["result"]
        self.assertEqual(encoded_result["window"], result["window"])
        self.assertEqual(encoded_result["stats"], result["stats"])
        table = encoded_result["propertyTable"]
        decoded = []
        for node in encoded_result["nodes"]:
            self.assertNotIn("computedProperties", node)
            restored = dict(node)
            restored["computedProperties"] = [table[index] for index in restored.pop("propertyIds")]
            decoded.append(restored)
        self.assertEqual(decoded, result["nodes"])
        referenced = {index for node in encoded_result["nodes"] for index in node["propertyIds"]}
        self.assertEqual(referenced, set(range(len(table))))

        request["requestId"] = "projection-missing"
        request["options"] = {"addresses": [first["address"], "9999"]}
        missing = self.host.invoke(request)
        self.assertNotEqual(missing.exit_code, 0)
        self.assertEqual(missing.response["error"]["code"], "PROJECTION_ADDRESS_NOT_FOUND")

    def test_a_property_key_naming_no_property_returns_the_skeleton(self) -> None:
        # Keys are checked for form only, and one that matches nothing keeps nothing: every
        # node comes back with its address, kind, excerpt, style name and indents, and an
        # empty `computedProperties`. The caller picks from that skeleton, then fetches the
        # chosen nodes' properties with `options.addresses`.
        self.assertRegex(SKELETON_PROPERTY_KEY, PROPERTY_KEY_PATTERN)
        fixture = "STYLES-ODT-CONVERTED-LIKE.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        full = self.host.invoke(self.project_request(fixture, source_sha256, "projection-full"))
        self.assertEqual(full.exit_code, 0, full.response)
        full_result = full.response["result"]
        self.assertIsNone(full_result["window"]["nextOffset"])
        styled = [node["address"] for node in full_result["nodes"] if node["computedProperties"]]
        self.assertGreaterEqual(len(styled), 2)

        request = self.project_request(fixture, source_sha256, "projection-skeleton")
        request["options"] = {"propertyKeys": [SKELETON_PROPERTY_KEY]}
        skeleton = self.host.invoke(request)
        self.assertEqual(skeleton.exit_code, 0, skeleton.response)
        result = skeleton.response["result"]
        self.assertEqual(
            result["nodes"],
            [{**node, "computedProperties": []} for node in full_result["nodes"]],
        )
        self.assertEqual(result["stats"]["nodeCount"], full_result["stats"]["nodeCount"])
        self.assertLess(result["stats"]["projectionBytes"], full_result["stats"]["projectionBytes"])

        chosen = [styled[-1], styled[0]]
        detail_request = self.project_request(fixture, source_sha256, "projection-detail")
        detail_request["options"] = {"addresses": chosen}
        detail = self.host.invoke(detail_request)
        self.assertEqual(detail.exit_code, 0, detail.response)
        self.assertEqual(
            detail.response["result"]["nodes"],
            [node for node in full_result["nodes"] if node["address"] in chosen],
        )

    def test_omitting_effective_indents_drops_only_them_from_the_skeleton(self) -> None:
        # `effectiveIndents: "omit"` removes the one field the skeleton still carries
        # beyond addresses, kinds, excerpts, style names and outline levels. Explicit
        # `include` is the default; the chosen nodes' own request still has the indents.
        fixture = "STYLES-ODT-CONVERTED-LIKE.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)

        def skeleton(request_id: str, **options: str) -> dict:
            request = self.project_request(fixture, source_sha256, request_id)
            request["options"] = {"propertyKeys": [SKELETON_PROPERTY_KEY], **options}
            response = self.host.invoke(request)
            self.assertEqual(response.exit_code, 0, response.response)
            return response.response["result"]

        default = skeleton("projection-skeleton")
        included = skeleton("projection-skeleton-include", effectiveIndents="include")
        omitted = skeleton("projection-skeleton-omit", effectiveIndents="omit")
        self.assertEqual(included, default)
        indented = [node["address"] for node in default["nodes"] if "effectiveIndents" in node]
        self.assertGreaterEqual(len(indented), 1)
        self.assertEqual(
            omitted["nodes"],
            [
                {key: value for key, value in node.items() if key != "effectiveIndents"}
                for node in default["nodes"]
            ],
        )
        self.assertEqual(omitted["stats"]["nodeCount"], default["stats"]["nodeCount"])
        self.assertLess(omitted["stats"]["projectionBytes"], default["stats"]["projectionBytes"])
        self.assertEqual(omitted["readContractVersion"], 7)

        detail_request = self.project_request(fixture, source_sha256, "projection-detail")
        detail_request["options"] = {"addresses": indented[:1]}
        detail = self.host.invoke(detail_request)
        self.assertEqual(detail.exit_code, 0, detail.response)
        self.assertIn("effectiveIndents", detail.response["result"]["nodes"][0])

    def test_default_and_explicit_inline_are_identical_and_table_round_trips(self) -> None:
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(STYLE_CORPUS / fixture)
        absent_request = self.project_request(fixture, source_sha256, "projection-inline")
        explicit_request = self.project_request(fixture, source_sha256, "projection-inline")
        explicit_request["options"] = {"propertyEncoding": "inline"}
        table_request = self.project_request(fixture, source_sha256, "projection-table")
        table_request["options"] = {"propertyEncoding": "table"}
        absent = self.host.invoke(absent_request).response["result"]
        explicit = self.host.invoke(explicit_request).response["result"]
        encoded = self.host.invoke(table_request).response["result"]
        self.assertEqual(absent, explicit)
        self.assertNotIn("propertyTable", absent)
        self.assertEqual(encoded["window"], absent["window"])
        self.assertEqual(encoded["stats"], absent["stats"])
        table = encoded["propertyTable"]
        decoded = []
        for node in encoded["nodes"]:
            restored = dict(node)
            restored["computedProperties"] = [table[index] for index in restored.pop("propertyIds")]
            decoded.append(restored)
        self.assertEqual(decoded, absent["nodes"])

    def test_a_mismatched_source_fingerprint_is_rejected(self) -> None:
        fixture = "STYLES-ODT-AUTOMATIC.odt"
        self.stage(STYLE_CORPUS / fixture)
        result = self.host.invoke(self.project_request(fixture, "0" * 64, "projection-sha"))
        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["error"]["code"], "SOURCE_HASH_MISMATCH")

    def test_effective_indents_include_loext_font_relative_indents(self) -> None:
        # LibreOffice writes an indent given in character units as
        # `loext:margin-left`/`loext:text-indent` in `ic`, which
        # computedProperties cannot list; effectiveIndents reports it in
        # points. The fixture is a synthetic rewrite of
        # `fixtures/corpus/CORPUS-ODT-MIN.odt`.
        automatic = (
            '<style:style style:name="P1" style:family="paragraph">'
            '<style:paragraph-properties fo:margin-left="2cm" style:auto-text-indent="false"'
            ' loext:margin-left="2.08ic" loext:text-indent="-2.08ic"/>'
            '<style:text-properties style:font-size-asian="12pt"/></style:style>'
        )
        body = '<text:p text:style-name="P1">a</text:p>'

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
        self.assertNotIn("xmlns:loext=", original)
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:document-content ",
            '<office:document-content xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0" ',
            1,
        ).replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]

        fixture = "SYN-LOEXT-INDENT-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten.encode("utf-8")
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)

        result = self.host.invoke(self.project_request(fixture, sha256(target), "projection-indents"))
        self.assertEqual(result.exit_code, 0, result.response)
        projection = result.response["result"]
        self.assertEqual(projection["readContractVersion"], 7)
        (node,) = [node for node in projection["nodes"] if node["kind"] == "paragraph"]
        indents = node["effectiveIndents"]
        # Both spellings sit on one element; the later one (loext) is what
        # LibreOffice lays the paragraph out with.
        self.assertEqual(
            indents["marginLeft"],
            {
                "pt": 24.96,
                "source": {
                    "attribute": "style:paragraph-properties/loext:margin-left",
                    "value": "2.08ic",
                    "style": "P1",
                    "level": 0,
                },
            },
        )
        self.assertEqual(indents["textIndent"]["pt"], -24.96)
        self.assertNotIn("unresolved", indents["marginRight"])
        computed = {item["propertyKey"]: item["value"] for item in node["computedProperties"]}
        self.assertEqual(computed["style:paragraph-properties/fo:margin-left"], "2cm")
        self.assertFalse(any("loext:" in key for key in computed))

    def fence_request(
        self,
        fixture: str,
        source_sha256: str,
        operation: str,
        anchor: str,
    ) -> dict:
        arguments = (
            {"styleProperties": [{"propertyKey": "style:paragraph-properties/fo:orphans", "propertyValue": "3"}]}
            if operation == "set_style_properties"
            else {"styleName": "P1"}
        )
        operation_version = {
            "set_style_properties": 8,
            "reanchor_paragraph_style": 3,
        }[operation]
        return {
            "protocolVersion": 1,
            "requestId": f"fence-{operation}-{anchor.replace('/', '-')}",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/fence.odt",
            "operations": [
                {
                    "name": operation,
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "paragraph-path",
                        "anchor": anchor,
                    },
                    "arguments": arguments,
                    "preconditions": {"expectedStyleName": "P1"},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": "plan"},
        }

    # Table-row addresses are not accepted by style operations, checked
    # across the protocol boundary.
    #
    # The projection produces `table-row`/`table-column` addresses, while a
    # style operation's landing-point predicate still requires `text:p` or
    # `text:h`. Eight outcomes (two operations x four addresses): in
    # `SYN-ROW-TARGET.odt`, `office:text`'s child at index 0 is
    # `text:sequence-decls`, so the table lands at `1`, the table row at
    # `1/1`, the paragraph after it at `2`, the list at `3`, and the heading
    # at `4`.
    #
    # **The assertion is pinned verbatim to `error.code`, not to `status`**:
    # once the fence is
    # removed, the landing point is still `table:table-row`, so the
    # `expectedStyleName` precondition immediately fails to match, `status`
    # is still `error`, only the code changes to
    # `OPERATION_STYLE_PRECONDITION_MISMATCH`. Asserting on `status` alone
    # would leave this test green even after the fence is removed.
    #
    # **Four addresses, not two**: `text:list` is what turns a landing that
    # only special-cases `table:table-row` red; the two accepted-side
    # addresses turn a landing that fails this operation for the whole
    # document red, and `text:h` separately turns a landing that only
    # recognizes `text:p` red.
    #
    # **This explanation is deliberately a comment, not a docstring**:
    # `unittest -v` prints a docstring's first line on the line **after**
    # the test name, and the instrument checking this test's output
    # requires the name to end with ` ... ok` on the same line. Adding a
    # docstring makes that check unable to read the green side -- this was
    # verified in practice when it landed.
    def test_table_row_addresses_are_not_accepted_by_style_operations(self) -> None:
        fixture = "SYN-ROW-TARGET.odt"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        rejected = {"table-row": "1/1", "text-list": "3"}
        accepted = {"text-p": "2", "text-h": "4"}
        for operation in ("set_style_properties", "reanchor_paragraph_style"):
            for label, anchor in rejected.items():
                with self.subTest(operation=operation, anchor=label):
                    result = self.host.invoke(
                        self.fence_request(fixture, source_sha256, operation, anchor)
                    )
                    self.assertEqual(result.response["status"], "error", result.response)
                    self.assertEqual(
                        result.response["error"]["code"],
                        "OPERATION_STYLE_TARGET_INVALID",
                        result.response,
                    )
            for label, anchor in accepted.items():
                with self.subTest(operation=operation, anchor=label):
                    result = self.host.invoke(
                        self.fence_request(fixture, source_sha256, operation, anchor)
                    )
                    self.assertEqual(result.exit_code, 0, result.response)
                    self.assertEqual(result.response["status"], "success", result.response)


if __name__ == "__main__":
    unittest.main()
