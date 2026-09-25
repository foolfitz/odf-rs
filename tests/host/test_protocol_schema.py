import json
import pathlib
import unittest

from odf_rs_host.schema import SchemaViolation, StrictSchema, audit_closed_objects


ROOT = pathlib.Path(__file__).resolve().parents[2]


class ProtocolSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.request = StrictSchema(
            json.loads((ROOT / "schemas/protocol/v1/request.schema.json").read_text())
        )

    def valid_inspect(self) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "python-schema",
            "action": "inspect",
            "source": "input/sample.odt",
            "expectedSourceSha256": "0" * 64,
            "options": {},
        }

    def test_valid_inspect(self) -> None:
        self.request.validate(self.valid_inspect())

    def test_project_property_encoding_enum_is_closed(self) -> None:
        value = self.valid_inspect()
        value["action"] = "project"
        for encoding in (None, "inline", "table"):
            value["options"] = {} if encoding is None else {"propertyEncoding": encoding}
            self.request.validate(value)
        value["options"] = {"propertyEncoding": "compact"}
        with self.assertRaises(SchemaViolation):
            self.request.validate(value)

    def test_project_effective_indents_enum_is_closed(self) -> None:
        value = self.valid_inspect()
        value["action"] = "project"
        for mode in ("include", "omit"):
            value["options"] = {"effectiveIndents": mode}
            self.request.validate(value)
        for mode in ("exclude", False):
            value["options"] = {"effectiveIndents": mode}
            with self.assertRaises(SchemaViolation):
                self.request.validate(value)

    def test_unknown_field_fails_closed(self) -> None:
        value = self.valid_inspect()
        value["workspace"] = "/untrusted"
        with self.assertRaises(SchemaViolation):
            self.request.validate(value)

    def test_action_specific_field_smuggling_is_rejected(self) -> None:
        value = self.valid_inspect()
        value["output"] = "out.odt"
        with self.assertRaises(SchemaViolation):
            self.request.validate(value)

    def test_validator_rejects_unknown_schema_keyword(self) -> None:
        with self.assertRaises(SchemaViolation):
            StrictSchema({"type": "object", "unevaluatedProperties": False})

    def test_property_named_type_is_not_mistaken_for_schema_keyword(self) -> None:
        schema = StrictSchema(
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["type", "value"],
                "properties": {
                    "type": {"const": "number"},
                    "value": {"type": "number"},
                },
            }
        )
        schema.validate({"type": "number", "value": 1.5})

    def test_production_operation_number_and_unknown_field(self) -> None:
        value = self.valid_inspect()
        value.update(
            {
                "action": "apply",
                "output": "output/result.ods",
                "operations": [
                    {
                        "name": "set_cell_range_values",
                        "operationVersion": 3,
                        "target": {
                            "documentFamily": "spreadsheet",
                            "sheetName": "資料",
                            "range": "A1",
                        },
                        "arguments": {
                            "values": [[{"type": "number", "value": 1.5}]]
                        },
                        "preconditions": {
                            "expectedMatches": 1,
                            "expectedValueSha256": "1" * 64,
                        },
                    }
                ],
                "options": {
                    "validationProfile": "strict-odf",
                    "odfVersion": "1.4",
                    "mode": "plan",
                },
            }
        )
        self.request.validate(value)
        value["operations"][0]["arguments"]["formula"] = "of:=1+1"
        with self.assertRaises(SchemaViolation):
            self.request.validate(value)

    def test_all_protocol_objects_are_closed(self) -> None:
        observed = {}
        for name in ("request", "response"):
            document = json.loads(
                (ROOT / f"schemas/protocol/v1/{name}.schema.json").read_text()
            )
            observed[name] = audit_closed_objects(document)
        # This sentinel tracks the schema's closed-object count so any change to
        # its shape has to touch this test deliberately. History of how the two
        # numbers below were reached, oldest first:
        # - Adding frameTextOperationArguments took the count from 23 to 24.
        # - Adding three style operations and their shared defs took it from 24
        #   to 37.
        # - Adding project added projectOptions/projectRequest to the request
        #   (37->39) and computedStyleProperty/projectionNode/projectionStats/
        #   projectResult to the response (34->38).
        # - Adding projectionWindow took the response from 38 to 39; the
        #   request side only appended an offset field inside the existing
        #   projectOptions, so its object count was unchanged.
        # - Adding repair added repairPlanOptions/repairCommitOptions/
        #   experimentalRepairOperation (with target/arguments)/
        #   repairPlanRequest/repairCommitRequest to the request (39->46), and
        #   validationVerdict/repairMetric/repairOperationStatus/
        #   repairPlanResult/repairCommitResult/repairOutput to the response
        #   (39->45).
        # - Adding deleteUnusedAutomaticStylesOperation (with target/
        #   arguments) took the request from 46 to 49.
        # - Turning validationVerdict into a two-branch oneOf (an
        #   "undetermined" verdict must carry a cause) removed the outer
        #   object schema (-1) and added one closed object per branch (+2),
        #   taking the response from 45 to 46.
        # - Adding convergeDuplicateAutomaticStylesOperation (with target/
        #   arguments) took the request from 49 to 52. A later change turned
        #   the existing styleFamily from a const into an enum, which left the
        #   object count unchanged.
        # - Adding filteredForeign took the response from 46 to 47; on the
        #   request side, three validationProfile enums each gained one value,
        #   leaving the object count unchanged.
        # - Adding the items object for validationSummary.validatedParts took
        #   the response from 47 to 48; diagnostic.subject, added in the same
        #   batch, is a scalar field and does not add to the object count. The
        #   request side was untouched.
        # - Adding capabilities.readContracts (a closed object) took the
        #   response from 48 to 49; the three readContractVersion and
        #   autoContentStyles `description` fields are not objects and do not
        #   add to the count. The request side was untouched.
        # - Adding deleteUnusedConvertedNamedStylesOperation (with target/
        #   arguments) took the request from 52 to 55. That operation's fence
        #   is decided by a *fingerprint* rather than by style:family, so its
        #   target has no styleFamily field — that is a substantive difference
        #   from the earlier two repair operations, not an omission.
        # - Adding renameConvertedNamedStylesOperation (with target/
        #   arguments) took the request from 55 to 58. As with the previous
        #   operation, its target has no styleFamily field because its fence
        #   is decided by a fingerprint; this operation additionally takes no
        #   arguments at all (`arguments` is an empty closed object).
        # - Adding repairCommitOperationStatus and the items object for its
        #   renamed[] took the response from 49 to 51: repairOperationStatus
        #   (the plan side) is unchanged byte-for-byte, so this is a +2
        #   addition rather than a rewrite. The request side was untouched.
        # - Adding effectiveIndents/effectiveIndent/indentSource for the
        #   projection's effective paragraph indents took the response from 51
        #   to 54. The request side was untouched.
        # - set_style_properties v8 wraps its assignments in an arguments
        #   object holding the styleProperties list, taking the request from 58
        #   to 59.
        # - Adding setPageLayoutPropertiesOperation took the request from 59 to
        #   64: the operation object, its target, its arguments and its
        #   preconditions, plus pageLayoutPropertyAssignment (it cannot reuse
        #   stylePropertyAssignment, whose key pattern is wider than this
        #   operation accepts). On the response side, setPageLayoutPropertiesArguments
        #   and pageLayoutPreconditions took it from 54 to 56; that operation's
        #   assignment items reuse the existing styleAssignmentArguments, and the
        #   new `master-page-name` anchorType and operation name are enum members,
        #   which are not objects.
        # - Adding deleteDuplicateAutomaticStyleDefinitionsOperation (with
        #   target/arguments) took the request from 64 to 67.
        # - Adding bindDocumentSettingsOperation and
        #   completeLayoutGridOperation (each with a target and arguments)
        #   took the request from 67 to 73.
        # - The table-encoded projection node adds one closed response object;
        #   propertyTable is an array and propertyEncoding stays inside the
        #   existing request options object.
        # - Adding the tables action added tablesOptions/tablesRequest to the
        #   request (73->75), and tablesResult (with its stats object),
        #   tablesWindow, tableGrid, tableGridParent, tableGridColumn,
        #   tableGridRow, tableGridPosition and the three cell forms to the
        #   response (57->68).
        # - Adding disableExternalLeadingUnderWordGridMetricsOperation (with a
        #   target and arguments) took the request from 75 to 78.
        self.assertEqual(observed["request"], (78, []))
        self.assertEqual(observed["response"], (68, []))


if __name__ == "__main__":
    unittest.main()
