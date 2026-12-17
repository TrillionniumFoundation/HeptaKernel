# Ordinary source-model plan for the per-CPU slow-fold leaf

This package supplies a fixed ordinary-bytearray driver for the previously reviewed numeric leaf in src/linux_percpu_counter_fold.hepta. It is source only. No fixture enumeration, Python AST check, original model import, HIA parse, HIA entry, compiler, linker, native object, library, guest or CI has run as part of this preparation.

The frozen subject is Git blob 33a2d22c66ee75466e992dd2f8aa278023b9ebe7, 5,300 bytes. Its ABI is 77bb4ddcdea54d521fa13224f9e5acdbae75ca29, source relation 00a572a07a382727441f50e67417a4ae36d9e1fd and documentation b6ec688cd993da129635bf0a9b9f991c4ab014ff. Independent source review becf12d0de3d2bd5b0e5c35c7f235d43cb3c8495 remains unchanged. That source review establishes no actual source-model or compiler result.

## What the ordinary model will observe

The sole allowed public entry is native_linux_percpu_counter_fold_snapshot. Its observation is a 24-byte read-only record containing global count bits, a fresh-local observation word and amount bits. The separate mutable output is exactly 16 bytes. It contains a proposed global value and a full zero word representing the local numeric postcondition.

The independent oracle interprets global and amount as signed64 integers. It takes only the local word's low32 bits and converts those to a signed32 integer L. Its result is the direct Python integer expression:

    (G + (L + A)) % (1 << 64)

The second output word is zero. The oracle does not parse HIA instructions or reproduce a HIA dispatch loop. Signed conversion and the final modulo express the explicit x86-64 wrapping profile in the original source relation. A negative global result is not clamped, the amount is not converted between bytes and pages, and the high32 local bits carry no meaning.

Any input or output shape mismatch expects private component status1 and a byte-for-byte unchanged output. There must be no payload reads, stores or helper calls. A correct24/16 shape expects status0 and the complete16-byte numeric output. These statuses are not Linux errno values; the C slow path returns void.

All successful observations must use the original model's exact byte event sequence: input offsets0..23, obtained by the three reader calls at word offsets0,8,16, followed by output offsets0..15. The driver constructs the expected access-event SHA256 from those bytes and the original absolute guarded offsets. It does not replace or intercept Machine.access_event.

## Source lineage and unchanged model

The driver is tools/check_linux_percpu_counter_fold_source.py, blob ca17ac609dc193062e2bd3777a63704019a557fd, 50,948 bytes, SHA256 cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3.

Eleven complete literal replacements derive it from the reviewed batch driver4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236. Reversing all replacements recovers all48,624 original bytes. The source-relation JSON retains every full before/after replacement, not only line summaries.

Seventeen of the27 complete top-level function definitions are byte-identical to both the4e8 batch driver and its reviewed7ee499965b3cd57fc394a1210b7a4e6b98fad38d framework. They include the source reader, original-byte identity routines, guarded allocation routines, complete-write cleanup, artifact inventory, numeric width conversion, expected byte-access hash and load_original_core. The ten component-specific definitions provide the fold oracle, finite inputs, exact fold receipt expectations and shape/name/report adaptation.

The original model is 17640f77dd5ccaeb1a67042ca2006145cf1b286d, 44,786 bytes, SHA256 df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b. The unchanged loader verifies those exact bytes immediately before compiling and executing that original Python module. It does not import cached project code. The fixed module name keeps the original module's main path inactive. Only its original parse_program, Machine and View interfaces are later used.

The original model's rules, methods and limits remain untouched. There is no subclass, monkeypatch, profiler, new operation, HIA validator or interpreter. The other original driver sources and all referenced C/HIA/ABI/lock files are data inputs, not executed modules. One original HIA parser call is planned for the exact subject; every modeled entry is the same fixed public export. No private export is invoked separately.

| Existing bound | Retained value |
| --- | ---: |
| Steps per original model call | 2,000,000 |
| Call depth | 32 |
| HIA source bytes | 1,048,576 |
| Functions / blocks / statements | 128 / 1,536 / 8,192 |
| Finite ordinary case cap | 3,000 |
| Whole uncompressed trace | 64 MiB |
| One saved JSONL row | 65,536 bytes |
| Prefix and suffix guards | 32 bytes each |

The subject's expected original-parser inventory is3 functions,14 blocks,69 statements,5 local calls,0 imports and1 export. This is an expectation checked by the unchanged original parser in a future run; it is not a new parse result.

## Planned cases and their limits

The recipe covers representative values and exhaustive individual-bit perturbations within a finite inventory. It does not exhaust all192 input bits jointly.

| Recipe phase | Count derived from loop lengths |
| --- | ---: |
| Explicit zero/sign/wrap baselines | 16 |
| Every individual bit of each input word | 192 |
| Global/local/amount boundary combinations | 648 |
| Ignored upper32 local patterns | 272 |
| Local-plus-amount cancellation neighbors | 168 |
| Complete-sum cancellation neighbors | 168 |
| Fixed full-width arithmetic samples | 256 |
| Complete output replacement patterns | 3 |
| Incorrect input lengths | 34 |
| Incorrect output lengths | 26 |
| Both lengths incorrect | 4 |
| Shape refusal before either local-sign case | 6 |
| Total ordinary recipe | 1,793 |

These totals are plain loop-cardinality calculations. The recipe has not been enumerated, and there is no actual case inventory or execution count. The corresponding planned split is1,723 numeric successes and70 shape refusals. Actual report, trace and count fields remain null in this package.

Upper32 tests combine eight low32 values with zero, all ones and every single upper bit. They check that sign interpretation comes only from bit31 of the low32 portion. Boundary and cancellation cases distinguish sign extension from zero extension, the64-bit modular result from saturation, and the separate zero-local output from accidental preservation of old data.

The fixed integer sample generator is ordinary fixture construction. It is not a CPU identity, randomness source, scheduling event or live observation. No history of real shared counters is inferred from its values.

Three additional alias attempts use a fully allocated256-byte buffer with exact24/16 views. They cover the same start and one-byte overlap at either edge. The unmodified original caller-contract check must refuse before any source entry, model tick, byte access or store. The driver saves the full allocation before and after, rather than treating an attempted call as a HIA return. These three attempts are separate from the ordinary1,793-case plan.

## Original receipt arithmetic

The driver compares the complete original public/private function-entry counts, block counts and branch counts. It also checks the unchanged original access hash, loads/stores and selected operation counts.

The expected ticks are derived manually from the fixed original tick rules: one per function entry, block entry, body instruction and terminator. The original eight-byte reader costs139 ticks; the writer costs131. A successful public nonnegative-local path has34 ticks outside its callees and calls three readers and two writers:

    34 + 3*139 + 2*131 = 713

The negative-local path adds its const/subtract pair and therefore expects715 ticks. Both success paths have maximum depth2. Shape refusal expects13 ticks and depth1. This is a fixed receipt consistency relation, not a new HIA evaluator or a machine-code proof.

## Complete buffers and saved evidence

Each ordinary case uses two separate bytearray allocations with observed32-byte prefix/suffix guards. Before and after records retain the full allocation hex, payload spans, payload hex, actual guard hex and complete raw identities. The readonly allocation must remain entirely equal, and the mutable allocation must equal its original guards around the complete independent expected output.

Every original model receipt is saved in cases.jsonl.gz alongside these full buffers. The driver preserves each original JSONL row identity, then reads the whole gzip back. This second pass reconstructs expected ordinary buffers from the fixed recipe, checks every saved row's full bytes, oracle result, guards and access receipt, and checks all alias geometry and zero-entry records. It performs no second HIA call.

attempt-ledger.jsonl records each actual attempted, returned or refused operation. An exception after an entry is not invented into a completed return. A failing case retains the in-memory observation and attempts to save failed-case.json when I/O permits. The original BaseException failure path removes an unverified PASS before any secondary inventory or report write. Cleanup errors are recorded when possible; failure evidence is not guaranteed against an unwritable filesystem.

There are24 frozen dependencies totaling523,724 bytes. Together with the new driver, a future success receipt has25 exact source inputs totaling574,672 bytes. It must retain those25 snapshots, case-inventory.json, cases.jsonl.gz, attempt-ledger.jsonl, trace-record-index.json and report.json:30 regular files,29 artifacts before the final report. All saved files use0600. Original inputs, their saved copies, the whole trace, row index, ledger and all artifact identities are reread before PASS. Final report readback and summary printing stay within the existing failure-cleanup boundary.

The future report schema is heptakernel.linux-percpu-counter-fold-source-model.v1 and its success status is SOURCE_MODEL_NUMERIC_PASS. This document does not provide such a report.

## Remaining kernel obligations

This is a closed arithmetic leaf over caller-supplied packed observations. It does not acquire the global count or a fresh current-CPU local value under the original lock, prevent migration, choose a real per-CPU slot, prove lifetime or make an atomic publication. Fixture success cannot establish those preconditions.

The slow/fast threshold decision, abs corner cases, CAS and retry loop, interrupts, CPU hotplug, allocation, aggregation, vm_acct_memory/vm_unacct_memory calls, read-positive snapshot acquisition and rollback completion remain outside this source-model plan. The output's eight-byte zero wire word is not authority to write eight bytes to Linux's four-byte local counter.

Independent driver review and a real original-model run are still required. Compiler admission and native behavior need their own evidence. No workflow was activated, no ref changed, and full Linux/runtime acceptance remains HOLD.
