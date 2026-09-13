# Phase 3 固定 validation corpus

本目錄的正式資產由 `generate.py` 產生，輸入是 Phase 0 已固定、由 LibreOffice 26.2.4.2 headless
生成的三份 ODF 1.4 最小文件。生成器只做兩類預先登錄的變化：

1. 把五個標準 XML stream root上的 `office:version`／`manifest:version` 從 `1.4` 換成目標版本，
   產生 ODF 1.2、1.3、1.4 × ODT、ODS、ODP 九份正向候選。ODF 1.2另依ADR-0012精確移除
   `style:contextual-spacing`、`number:min-decimal-places`與空的
   `style:header-first`／`style:footer-first`；不做其他schema驅動刪除。
2. 由每份正向候選各產生三個單一mutation：content未知element、styles未知element、manifest的
   `content.xml` entry缺少media type。

正向「候選」只有在固定 OASIS schema、Jing 20220510與本專案adapter全部接受後，才能成為Phase 3
正式正向證據。生成失敗或任一候選不合法時不得刪除該版本／文件族；依EXP-P3-001預先登錄把實驗
標成 `BLOCKED`，另開實驗處理。

正式生成命令：

```bash
python3 fixtures/phase3/generate.py \
  --repo . \
  --output-root <不存在的暫存目錄>/phase3 \
  --generated-at 2026-08-04T00:00:56+08:00
```

先在repository外生成並驗證，再以相同bytes納入本目錄。`corpus-lock.json`固定每份package與每個
entry的size、CRC32與SHA-256；正式runner不得依檔名推定版本或expected verdict。

所有衍生fixture沿用本專案 `MIT OR Apache-2.0`，原始LibreOffice生成器、build ID、filter、locale與
實際授權證據仍由 `fixtures/corpus.json` 與 `EXP-P0-005-corpus-baseline` 追溯。本目錄不含第三方
validator binary，也不納入MathML3 schema。
