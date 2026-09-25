# AGENTS.md

This file is for any agent working in this repository. There are two kinds of
task; decide which one you have before running anything.

- **Repairing documents** with the existing tool: follow the section below and
  do not change any code.
- **Changing odf-rs itself**: read [`CLAUDE.md`](CLAUDE.md). Its commands and
  ground rules apply to every agent, not only Claude Code.

## Repairing documents

The tool repairs automatic-style bloat in `.odt` and `.odp` files: duplicate
style definitions, duplicate styles that can be converged, and styles nothing
references. Spreadsheets (`.ods`) are refused. It does not fix layout, and a
successful repair does not mean the output passes schema validation.

Rules:

- Use only the commands below. Do not edit XML by hand, and do not compose your
  own JSON requests for `odf-tool protocol`.
- Never overwrite an input file. Write outputs to a directory outside this
  repository, and never commit them.
- Run every command from the repository root.

### 1. Build the tool

```bash
cargo build --release -p odf-tool
```

Always run this first; it takes seconds when nothing has changed. A binary
older than the protocol assets fails every step with exit status 1. Use
`target/release/odf-tool`; the debug binary belongs to the test procedure in
`CLAUDE.md`.

### 2. Run the pipeline

```bash
tools/repair_pipeline.py --binary target/release/odf-tool --assets . \
  --out-dir OUT --json OUT/report.json FILE...
```

### 3. Read the report: exit status 0 does not mean anything was repaired

Exit status 0 means the pipeline and the tool worked. It is still 0 when no
step found anything to repair, so always summarise the report with exactly
this:

```bash
python3 -c 'import json,sys
r=json.load(open(sys.argv[1]))
for d in r["documents"]:
    print(d["source"], "| ok steps:", d["stepsSucceeded"], "| output:", d["output"])
    for s in d["stepRows"]:
        if s["succeeded"]:
            m=s["plan"]["metric"]; print("  ", s["operation"], s["styleFamily"], m["name"], m["before"], "->", m["after"])' OUT/report.json
```

| What you see | Meaning | What to do |
| --- | --- | --- |
| `output: None` | Nothing was written for that document. | Report it. Do not try other tools. |
| `REPAIR_METRIC_NOT_IMPROVED` on a step | That step had nothing to fix. | Normal; ignore. |
| Exit status 1 and `TOOL_SCHEMA_ASSET_FAILURE` in stderr | The binary is stale. | Redo step 1, then rerun step 2 once. |
| Exit status 1, anything else | The driver or the tool failed; results say nothing about the document. | Report stderr. |
| Exit status 2 | Refused before running (for example `.ods`). | Report the message. Do not work around it. |

`output` is a path relative to `OUT`.

### 4. Report back

For each document: steps succeeded, output path, and every succeeded
operation with its metric `before -> after`.

Other repairs (document-settings binding, layout-grid completion) are not part
of this procedure. Tell the user they exist instead of attempting them.
