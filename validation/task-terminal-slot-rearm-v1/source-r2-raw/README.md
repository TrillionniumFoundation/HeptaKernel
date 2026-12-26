# Task lifecycle: complete R2 raw data and aggregate owner plan

This checkpoint adds the complete original compressed observations for the already completed task-slot R2 SOURCE run, verifies every recorded row with an independent data consumer, and introduces a separate aggregate-owner HIA planner. The task SOURCE run is qualified. The new aggregate HIA planner has static qualification and still requires its own ordinary SOURCE execution.

## Current implementation

- [Task-slot current qualification](../../../compatibility/task-terminal-slot-rearm-v1-source-qualification.json) and [integration notes](../../../docs/task-terminal-slot-rearm-v1-source-qualification.md).
- [Aggregate HIA source](../../../src/task_aggregate_owner_plan_v1.hepta), [ABI](../../../compatibility/task-aggregate-owner-plan-v1-abi.json), [generator](../../../tools/author_task_aggregate_owner_plan_v1.js), [independent model](../../../tests/task_aggregate_owner_plan_v1_reference.js), [260 complete cases](../../../tests/task_aggregate_owner_plan_v1_cases.json), and [design notes](../../../docs/TASK_AGGREGATE_OWNER_PLAN_V1.md).
- [Root result](root-result.json), [whole-object map](root-row-map.json), and [root final](root-final.json).

The old local rearm helper writes the next task slot. The aggregate component also validates the associated identity, lifecycle revision, TLS ownership and generation, parent usage baseline, and child usage accounting. It constructs a separate next logical state after validating the whole previous state. It uses existing HIA operations and preserves the old core bytes.

The aggregate checker accepts general nonzero epochs for LIVE, WAITABLE, and CONSUMED states. The planner requires CONSUMED and advances the epoch, revision, child incarnation, and child ownership epoch by exactly one with overflow rejection. Its additional 88-byte prior-parent baseline permits verification of the already merged child usage without pretending that a maximum can be subtracted. The next plan retains the current parent totals and clears old child event and TLS receipts.

The 1,960-byte current state, 304-byte request, and 1,960-byte planned state have exact layouts in the ABI. The real owner remains responsible for authenticating history, quiescing users, reclaiming or allocating resources, and atomically installing a plan.

## Complete original raw bodies

| Original file | Rows | Raw bytes | Complete gzip bytes |
| --- | ---: | ---: | ---: |
| [task-cases.jsonl.gz](gzip/task-cases.jsonl.gz) | 535 | 6,971,989 | 170,371 |
| [language-conformance.jsonl.gz](gzip/language-conformance.jsonl.gz) | 79 | 39,031 | 7,066 |
| [observer-refusals.jsonl.gz](gzip/observer-refusals.jsonl.gz) | 10 | 1,144 | 423 |
| Total | 624 | 7,012,164 | 177,860 |

These are the three complete actual gzip objects, with actual binary CREATE acknowledgements. Their five original binary pages cover every compressed byte. A separate consumer verified compressed and raw SHA256, Git blob identities, byte counts, gzip CRC32 and ISIZE, line counts, final LF, and a single gzip member. It kept no whole decompressed raw buffer.

The data-only archive process ran once and exited zero. It read the previously produced raw files and performed no SOURCE, VM, compiler, native, or guest execution. Original source versions were unchanged. The complete collection retains all 50 read responses, including one transport failure. A root-authorized read-only recovery obtained the missing launch-lock metadata once; the original failure and the eleven earlier successful metadata responses remain preserved.

Evidence:

- [Complete root byte qualification](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/a473f67edca61860fd72f6f1e5038dab23368cff.json).
- [Complete actual collection index](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/9391d1f1f7fc75da050c99085a9b79280be73675.json).
- [Actual archive report capture](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/c8a9556bf6122d1bb413be36f02d6dfc724f0046.json).
- [Original process authority](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/657ebe9144065ceeb4d23a6d4f069272ca6acfc1.json).
- [Complete process durable captures before/batch](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/3bc0e10f884855a594f2d26689a3dc28ab2d4bf8.json) and [after](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/948c575010f07d0893a3f0c6db9adad2d8f0c8e3.json).
- [Preserved transport failure](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/80fcbefa56efdd460e09ef56fc16e0c597cde35d.json) and [bounded read-only recovery release](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/056c31b2318cef04c178b4cf86c0b053b330b740.json).

## Independent bounded data semantics

The independent consumer accepted all 535 target records: 144 admitted and 391 refused. It checked all 79 language records, including 20 ordinary returns, seven entered failures, ten pre-entry refusals, and 42 parser refusals. It checked all ten observer-refusal records and independently applied their corruptions to an actual admitted record.

It verified complete roots and guards, ordered recorded stores and live load values, eligible source sites, visited-block instruction counts, per-record counter contributions, and loan lifecycle constraints. The seven entered failures retain the effects that actually occurred, including one store. The independent totals agree with the original report:

| Counter | Actual total |
| --- | ---: |
| Parses | 80 |
| Calls / returns | 562 / 555 |
| Internal calls | 20,794 |
| Instructions / blocks | 2,356,812 / 369,789 |
| Loads / stores | 135,504 / 17,284 |
| Loans started / ended | 1,247 / 1,247 |

All 394 numeric tokens above JavaScript's safe integer range were preserved as exact integers. The stream consumer used at most a 65,536-byte raw chunk and a 22,260-byte line, with no retained raw bytes after completion.

The public host consumer consists of [math](../../../tests/task_terminal_slot_rearm_v1_raw_math.js), [row reader](../../../tests/task_terminal_slot_rearm_v1_raw_reader.js), [stream controller](../../../tests/task_terminal_slot_rearm_v1_raw_stream.js), [framer](../../../tests/task_terminal_slot_rearm_v1_raw_framer.js), [replay entry](../../../tests/task_terminal_slot_rearm_v1_raw_replay.js), and [fixed specification](../../../tests/fixtures/task_terminal_slot_rearm_v1/raw-semantic-spec.json). These are host validation tools; the kernel operation is HIA.

For exact replay, load the complete role texts from the [24-input index](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/62517172999e53f123d009dd7ff42c9173208bf3.json), resolve each original identity through the root object map, and apply any declared private projection with the owner's matching bindings. The [contract](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/c0c4b56c54e486f55fcfeaf1d23a712c686b823f.json) defines the entry and stream interface. Feed the complete gzip pages in their original order. The [9,387-byte actual result](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/4207896aa9cfcb5ec7ffa4a5edfb4043fa0e8563.json) and [root semantic qualification](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/522e3bb232c559482c762969f1a1e238621c17e1.json) are the comparison targets. The earlier 931-check synthetic qualification is retained separately from this actual-data result.

The observation format does not independently establish source load order or ordering between the separate memory and loan lists. Failed executions have their actual backing and counters; absent execution traces are not reconstructed.

## Aggregate static qualification

The aggregate package has 1,671 reproduced static checks plus 84 additional root checks of complete artifacts, generation, whole-file inverses, and current preimages. Its six canonical files total 441,970 bytes. The finite set contains 55 successful plans, 11 valid non-CONSUMED states, four exhausted counters, and 190 other refusals.

The HIA body has 24 functions, 189 blocks, and 2,737 instructions including terminals. The largest block has 61 instructions, the maximum physical block parameters are six words, and maximum call depth is four. Existing runtime limits remain unchanged. The [complete root static qualification](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/5fa7185a9fef8ff699cf9250ae362e2971fdf8e1.json) binds the full generator, oracle, source, fixtures, and both whole-file inverse chains.

An ordinary SOURCE consumer for this separate component is being qualified in a subsequent checkpoint. Static success here is not reported as execution.

## Publication and remaining gates

The root publication checks the exact old blob of every changed path, builds bounded tree requests, verifies the complete changed-tree diff, verifies all 1,074 retained source pins, and updates main with one non-forced expected-head compare-and-swap. The [previous checkpoint's actual publication receipt](../../../validation/task-terminal-slot-rearm-v1/source-r2-raw/objects/355eaebc6df1b7c57263cf0c6abb7e2f6af91c0c.json) is retained. Root final describes readiness; actual publication confirmation is recorded after the compare-and-swap.

This change supplies complete bounded raw-data evidence and a new HIA aggregate implementation. Native generation and execution, physical resource ownership and reclamation, compatibility with the older selected-return path, default runtime integration, Linux workload compatibility, concurrency ordering, and full HIA closure remain open. Coverage statuses retain their prior values; only a progress checkpoint is appended.
