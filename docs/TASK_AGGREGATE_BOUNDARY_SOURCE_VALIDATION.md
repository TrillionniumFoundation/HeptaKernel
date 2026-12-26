# Aggregate boundary SOURCE validation

The HIA aggregate owner and rearm planner use the 1960-byte generation-aware state layout and the 304-byte request. This checkpoint executes the separate 34-case owner-boundary fixture, preserving the original HIA subject and SOURCE VM.

## Actual execution and complete output review

The one SOURCE process completed with exit 0: 3 framework tests, 68 calls, 68 returns and 68 observer passes. Owner checks accepted 28 cases and refused 6. Rearm planning accepted 13 and refused 21. The raw streams contain 68 case observations and 68 check records, totaling 12,415,540 bytes.

An ordinary data-only process produced two deterministic gzip files totaling 1,318,867 bytes. All 22 original H pages were captured with stable versions, preserved as five Git binary fragments and five completely GET-verified UTF-8 page packets. Binary Git GET is not supported by the connector and is not claimed. The single 523-byte compressed checks fragment is also its whole file; the larger file is represented by four ordered fragments.

The same independently inflated raw chunks feed two separate readers. Both consumed every original byte and matched the complete original report, all 68 call summaries, memory stores, control-flow counters and output guards. The root replay is `3182b8cbf387924032727ae35d78e28963e081eb`. Compressed and inflated SHA256/Git identities, LF counts, CRC32, ISIZE and complete EOF are checked separately.

## Interfaces and source files

- `tools/run_task_aggregate_boundary_source.py`: the actual bounded SOURCE driver.
- `tools/task_aggregate_boundary_raw_data/critical.js`: strict original critical-file validation.
- `tools/task_aggregate_boundary_raw_data/reader.js` and `stream.js`: full original row and stream validation.
- `tools/task_aggregate_boundary_raw_data/independent_reader.js`: separate row-by-row arithmetic and state model.
- `tools/task_aggregate_boundary_raw_data/dual.js`: passes each bounded raw chunk to both readers and compares the final results.
- `tools/task_aggregate_boundary_raw_data/replay.js`: binds the primary reader to the complete original critical files and immutable raw metadata.
- `tools/archive_task_aggregate_boundary_source_raw.py`: the actual two-stream data-only archive producer.
- `tests/fixtures/task_aggregate_owner_plan_v1/aggregate-owner-boundary-supplement-r1.json`: the fixed 34-case input.

The dual reader accepts the complete code-role map, the original public critical capsule, actual selection, existing workspace binding, root process qualification identity and original before/after raw metadata records. Call begin for boundary-cases.jsonl, push contiguous Uint8Array chunks of at most 65,536 bytes, end, then repeat for boundary-checks.jsonl and finish. Gzip capture and inflation have separate explicit qualifications. The frozen contract/index is `99abc7039921e4d43aea263d5dccc7dc7e4f52f1`.

## Corrected validation defects

The first critical reader expected seven stat fields although the actual driver writes eight, including full st_mode. The repaired reader requires the exact eight fields, mode 0600, regular-file st_mode 33152, one link and complete before/after equality. All 16 wide nanosecond tokens remain exact integers. The original failed review and old seven-field synthetic sample remain retained. The SOURCE process and its outputs were not modified or repeated.

The original aggregate batch is separately retained. Its complete corrected replay passed all 520 task rows, 134 language rows and 13 observer refusals, totaling 65,866,547 raw bytes. The first global replay stopped at the fifth observer refusal because the reader expected a later block-count error rather than the earlier instruction-bound refusal. The donor had 37,631 instructions, exactly its bound, so the one-instruction mutation correctly triggers the bound refusal. The source and original output stay fixed. Only that observer message literal and the entry reader pin changed; the first failure and both earlier completed streams remain retained. The complete corrected result is ace7af721083c7975a873bfd47869e0c862145cd. Together the original and boundary batches account for 803 original rows and 78,282,087 raw bytes.

## Completion scope

These are SOURCE-interpreter and original-data results. Native compilation, privileged execution, default-runtime adoption, physical ownership/reclamation, evaluated configuration coverage, architecture compatibility and whole Linux completion retain their existing open gates. The manual CI entry has not been executed by this checkpoint.
