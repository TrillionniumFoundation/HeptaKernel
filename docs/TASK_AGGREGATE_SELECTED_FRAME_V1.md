# Aggregate selected-frame gate v1

This HIA component adds a readonly selected-return admission gate for the current 1,960-byte aggregate-owner image. It accepts a complete 304-byte request and returns the numeric address of the selected 160-byte frame after validating the aggregate, the selected task and logical TLS owner, every request binding, and every frame byte.

The component is src/task_aggregate_selected_frame_v1.hepta. Its new entry is:

    native_task_aggregate_selected_frame_v1(aggregate: readbuf, request: readbuf) -> u64

The new entry uses four physical argument words, read/trap effects, and no stores. Both readonly input regions may overlap. Callers must keep the snapshots stable while the call runs.

## Admission contract

The original nine aggregate checks and the complete 640/128 ledger loan run before the new request checks. The request magic is the little-endian eight-byte string HAGRET01, followed by version 1. The request binds the aggregate revision, registry epoch, selected slot, PID and incarnation, logical owner epoch, TLS generation, authority base, selected frame address, context base, CR3, active kernel GS, FS and GS. CPU and reserved words are zero. Bytes 144 through 303 contain the entire expected frame.

The selected slot must be parent 0 or child 1, the aggregate action must equal that slot, the selected task must be RUNNING, and its logical owner must be phase 2 with a positive TLS generation. An unselected fresh phase-0 owner remains allowed. Valid maximum-u64 revision and generation fields remain readable because this gate performs no increment.

Success returns authority_base + 320 for the parent or authority_base + 480 for the child. The original resource checks establish the numeric extent and exclude arithmetic wrap. Request field offsets and both selected-slot mappings are specified in compatibility/task-aggregate-selected-frame-v1-abi.json.

| Result | Meaning |
|---|---|
| Numeric selected frame address | All logical checks succeeded |
| u64 representation of -22 | Input sizes or request format invalid |
| u64 representation of -5 | Aggregate consistency invalid |
| u64 representation of -11 | Unsettled selection, stale complete binding, or unequal frame |

All ordinary results preserve every input byte and perform zero stores. The checked frame comparison stops at the first unequal byte and has a maximum of 160 iterations.

## Ownership boundary

The result validates the logical image and the caller's expected snapshot. Actual protected provenance, real context and frame mapping, hardware TLS installation, serialized selection, and protection against later teardown remain responsibilities of the real owner. A numeric resource address in a readbuf is not proof of the readbuf's physical origin.

This gate does not switch CPU context, install TLS, copy a frame, mutate the default runtime, or execute a guest. The legacy 1,408-byte authority and 3,584-byte transfer interfaces remain unchanged. Their consumers cannot accept the new aggregate image.

The candidate includes all 24 original aggregate function bodies and both original exports verbatim, plus this gate and one private frame comparator. Link this complete alternative component instead of the original aggregate object; linking both would duplicate the original public exports.

## Bounds and qualification

The complete source has 26 functions, 216 blocks and 2,972 static instructions. Its 129,264 bytes fit the existing 131,072-byte component text cap. The new entry's conservative transitive upper bounds are 27,106 instructions, 1,267 blocks, 3,536 byte loads, zero stores, and four active frames. The original 65,536-instruction, 8,192-block, 16-word compiler and four-frame limits are unchanged.

The finite reference fixture has 462 rows: 45 frame addresses and 417 refusals. It includes all 160 individual frame-byte mismatches for each slot, same-low32 stale full-u64 fields, maximum generations, unsettled actions, fresh selected and unselected owners, waiting-parent bindings, address/context endpoints, shape failures, and two overlapping readonly views. The frozen fixture was first checked against the independent finite relation model. The actual ordinary SOURCE run then parsed the complete HIA component with the frozen VM and executed all 462 gate calls successfully. Native compilation and kernel integration remain separate gates.

## Ordinary SOURCE validation

tests/task_aggregate_selected_frame_source_v1.py consumes the frozen original aggregate SOURCE VM and this exact new subject with an explicit 26-function signature map. It does not change the VM text or any capacity. Its only subject calls target the new gate; old aggregate campaigns are unchanged.

The driver takes an absolute input directory and a new absolute output directory whose final name is task-aggregate-selected-frame-v1-source-r1. The input directory contains the four exact pinned files listed in its MATERIAL mapping; each is a regular single-link 0600 file. The driver itself must also be regular, single-link and 0600.

    python3 DRIVER.py ABSOLUTE_INPUT_DIRECTORY ABSOLUTE_PARENT/task-aggregate-selected-frame-v1-source-r1

The completed SOURCE campaign has three passing tests and exactly 462 gate calls. It checks complete roots and external guards, full-u64 results, zero writes, recorded load bytes, the complete frame-comparison prefix, actual-block instruction/call/load counts, and the exact balanced ledger loan. Eight synthetic observer mutations add no subject calls.

All outputs are create-only. observations.jsonl retains each actual returned context or actual exception before observer decisions; checks.jsonl retains each decision. inputs.json, unit-test logs and report.json retain input identities, physical metadata, counters and failures. Unexpected exceptions are not replaced by fabricated result contexts. The first SOURCE process, job 1a2b0785b39-d253-2bdf4, completed with exit code 0, 184 stdout bytes and zero stderr bytes. There was one process start and no SOURCE retry.

## Actual SOURCE result and retained originals

The SOURCE report records 45 selected frame addresses and 417 expected refusals, with zero stores across every call. Its counters are 11,317,239 instructions, 457,317 blocks, 182,492 internal calls, 1,469,392 loads, and 439 started and ended loans. All eight synthetic observer mutations were rejected. The actual test log reports three passing tests.

Root checked the complete original report, input manifest and logs, all 13 durable process files, the issued request and the authoritative exit. The report review contains 75 checks and the process binding contains 24 checks. Original nanosecond values remain exact integer lexemes; the public evidence preserves a reversible path projection.

The two raw output streams have now been completely archived and independently consumed: 924 rows and 64,339,946 raw bytes, recovered from 7,056,812 gzip bytes through 109 original bounded pages. The frozen independent entry passed 2,127 original-capture and byte checks, then verified all 462 observation rows and all 462 decision rows. Its result confirms the same 45 addresses, 417 refusals, zero stores, counters and balanced loans. It preserves all 417 return-number tokens above JavaScript's safe integer range without rounding.

The observations gzip is retained as 18 actual Git binary parts with reversible full UTF-8 page packets; the checks gzip is a single actual Git binary object. Every part has its original CREATE acknowledgement. Root checked the complete finite result, all 17 frozen inputs, the 21 original public Git reads and six result/capture materialization strings. The SOURCE producer and archive were each run once; the data reader did not execute the subject again.

The data review checks complete backing bytes and guards, independent selected-handle/frame relations, recorded load bytes and source-function frequency, the entire frame-comparison prefix, block charges and ledger-loan closure. Complete preflight load order and chronology across separate event lists remain outside that reader. Physical mapping, hardware TLS and default-runtime adoption require the real owner integration.

See [SOURCE qualification](../compatibility/task-aggregate-selected-frame-v1-source-qualification.json) and the [original SOURCE evidence map](../validation/task-aggregate-selected-frame-v1/source-r1/row-map.json). The original source-only author document and all review inputs remain retained in the evidence map.
