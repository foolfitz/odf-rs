import json
import pathlib
import unittest

from odf_rs_lab.schema import SchemaViolation, StrictSchema, audit_closed_objects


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
        # ADR-0013 新增 frameTextOperationArguments，closed object 由 23 增為 24；
        # ADR-0020 新增三個樣式操作與其共用 defs，由 24 增為 37；
        # ADR-0023 新增 project：request 增 projectOptions／projectRequest（37→39），
        # response 增 computedStyleProperty／projectionNode／projectionStats／
        # projectResult（34→38）。
        # ADR-0025 新增 projectionWindow（response 38→39）；request 僅在既有
        # projectOptions 內追加 offset 欄位，物件數不變。
        # ADR-0029 新增 repair：request 增 repairPlanOptions／repairCommitOptions／
        # experimentalRepairOperation（含 target／arguments）／repairPlanRequest／
        # repairCommitRequest（39→46）；response 增 validationVerdict／repairMetric／
        # repairOperationStatus／repairPlanResult／repairCommitResult／repairOutput（39→45）。
        # ADR-0030 新增 deleteUnusedAutomaticStylesOperation（含 target／arguments）：46→49。
        # ADR-0031 把 validationVerdict 改為 oneOf 兩分支（undetermined 必帶 cause）：
        # 外層不再是 object schema（−1），兩個分支各為 closed object（+2），
        # response 45→46。
        # ADR-0032 新增 convergeDuplicateAutomaticStylesOperation（含 target／
        # arguments）：request 49→52。ADR-0033 只把既有 styleFamily 由 const 改為
        # enum，物件數不變。
        # ADR-0038 新增 filteredForeign（response 46→47）；request 端只把三處
        # validationProfile 的 enum 加一個值，物件數不變。
        # ADR-0042 新增 validationSummary.validatedParts 的 items 物件
        # （response 47→48）；同批新增的 diagnostic.subject 是純量欄位，
        # 不增物件數。request 端未動。
        # ADR-0069 `K-6` 新增 capabilities.readContracts（closed object，
        # response 48→49）；三個 readContractVersion 與 autoContentStyles 的
        # `description` 都不是物件，不增數。request 端未動。
        # ADR-0074 新增 deleteUnusedConvertedNamedStylesOperation（含 target／
        # arguments）：request 52→55。該操作的圍欄由**指紋**決定而非 style:family，
        # 故其 target 沒有 styleFamily 欄位——那是與前兩個修復操作的實質差異，
        # 不是漏寫。
        # ADR-0079 新增 renameConvertedNamedStylesOperation（含 target／arguments）：
        # request 55→58。同 ADR-0074，其 target 無 styleFamily 欄位——圍欄由指紋
        # 決定；本操作另外沒有任何 argument（`arguments` 為空 closed object）。
        # ADR-0084 新增 repairCommitOperationStatus 與其 renamed[] 的 items 物件
        # （response 49→51）：`repairOperationStatus`（plan 側）逐 byte 不動，
        # 故是 +2 而非改寫。**本哨兵不在起草時所引探針的封閉集合內**——該探針只跑
        # `cargo test -p odf-tool --lib surface`，碰不到 host 測試。request 端未動。
        self.assertEqual(observed["request"], (58, []))
        self.assertEqual(observed["response"], (51, []))


if __name__ == "__main__":
    unittest.main()
