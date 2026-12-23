# Three ktime leaves: shared source integration

This capsule preserves the independent source integration of ktime_set, ktime_add_safe and ktime_delta into the shared ordinary native adapter. It does not claim any new machine compilation, gate, load, call, guest or default-runtime integration.

The production native candidate is 5ac8c33b60b2685c8d5c82cca8d61e1be58ab277. Five pair edits followed by five delta edits reverse completely to the published order adapter 26a58af95cad7a023decd2f4ce6b56df8dc6f148. The static validator remains byte-identical to 8ee2dcae191015a71a8301a4559e853da09a16a6. Raw u64 inputs and returns, full source data pins, scalar metadata and the original stack policy remain unchanged.

## Actual outcomes

The first control cohort, job 1a2a2e483b7-d253-12f8b, ran all 56 controls and failed one AST data-reader assertion. The test helper accepted only the pair authors' json.loads form, but the fixed delta author declares a literal PINS list. All original R1 files, report, source snapshots, streams and model journals are retained. That report remains FAIL.

The independent R2 changes only three_author_pins: ktime_delta must be an ast.List read with ast.literal_eval, while set/add_safe retain the exact json.loads call check. All 56 test method bodies, the native/static files and outer driver are unchanged. Job 1a2a2ea8a5f-d253-13026 returned exit 0: 56 tests, 0 failures, 0 errors, complete outer 453/0 bytes and inner 60/8397 bytes. The controls report records 24.004 seconds.

The 45 retained methods operate on byte-inverted historical native ancestors and the unchanged current static validator. Eleven additional controls directly check the actual combined native candidate, its registry/data readers, the three current contracts and the original corpora. These scopes are explicit; reconstructing an ancestor is not counted as testing the new registry.

All 105 declared source-control inputs were actually read during the R2 controls and were unchanged in complete bytes and modes. Fourteen project modules were loaded. The complete native module was not imported; the control selects only ten named pure data functions. The source-control inventory is not a measured native build closure.

## Saved model records

Both cohorts retain the original raw JSONL records for 9,498 set cases, 12,033 add-safe cases and 3,314 delta cases. Delta retains 1,657 records for each export and preserves duplicate stimuli and labels. These are independent integer-model/synthetic-observer records, not native calls. The original individual leaf and adapter suites were not rerun.

All source integer JSON and JSONL bytes are preserved exactly. Packaging parses saved data using Python full-width integers and performs no model replay or project execution.

## Capsule and reproduction boundaries

raw-evidence.tar.xz includes both complete source trees, preparation and review artifacts, both complete source-control output trees, original durable request/stdin/status/stdout/stderr files for all six jobs, actual Git create responses and the pack driver. CAPSULE-INDEX.json records the original file inventory. manifest.json lists every member and its full identity/mode. readback.json records complete decompression and byte-for-byte comparison against every original. The pack job's own request and final streams are retained separately in pack-command-records.json to avoid a self-referential archive.

The archive readback PASS means completeness and integrity. Source qualification comes from the separately preserved actual R2 control report. No success is inferred for compiler/native/guest stages. The original stack budget and its formula remain 3 * (complete_body_bound + 8) + 4096 <= 65536.

Make/CI follow-up remains a separate revision. The current source cohort retains its frozen Make/workflow inputs; the read-only proposal explains the four required targets, fixed-input launchers and exact nested triggers.
