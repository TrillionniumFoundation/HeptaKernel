# Full HIA rewrite: remaining acceptance boundaries — 2026-12-23

The target remains the entire source, behavior, ABI, architecture and platform
scope of the Linux baseline recorded in [coverage.json](../compatibility/coverage.json).
This is a work map for that scope, not a reduction to the currently executable
x86-64 components. The current source ledger records `inventory_complete=false` and `full_rewrite_complete=false`.

| Inventory | Current recorded state |
| --- | --- |
| Whole-system gates | 17 pending: 13 IN_PROGRESS and four NOT_IMPLEMENTED |
| x86 syscall-table rows | 422 pending: 41 IN_PROGRESS and 381 NOT_IMPLEMENTED |
| Source-family obligations | 659 pending: four IN_PROGRESS and 655 NOT_IMPLEMENTED |
| Family distribution | 635 subtree families and 24 direct-leaf buckets; all 24 top-level Linux directories and root-level leaves accounted for |

The [time-family evidence refresh](../validation/kernel-time-coverage-refresh-20261223/source-r1/revision.json)
mapped the preceding 19 HIA time-source files with exact original evidence
hashes. The [jiffies64 unit-conversion source increment](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/source-r1/README.md)
adds the twentieth mapped source file. The [LP64 jiffies-to-units source increment](../validation/native-linux-jiffies-to-units-hz-v1-20261223/source-r2/README.md)
adds the twenty-first file with three exports and a completed 26-control campaign.
The [milliseconds/microseconds-to-jiffies source increment](../validation/native-linux-units-to-jiffies-hz-v1-20261223/source-r2/README.md)
adds the twenty-second file with two exports and a completed 26-control campaign.
The [jiffies/timespec64/clock source increment](../validation/native-linux-jiffies-clock-hz-v1-20261223/source-r1/README.md)
adds the twenty-third file with four exports and a completed 26-control campaign.
Every whole-gate, syscall and source-family status is preserved.

These are ledger inventories, not completion percentages. A helper function,
ordinary-host corpus or standalone stack check does not satisfy a whole syscall,
subsystem or platform obligation. Existing older checkpoints remain attributed
to their original candidates.

## Current completed increments and next boundaries — 2026-12-25

The later qualifications below update current planning. Earlier checkpoint
wording retains its original source and execution stage.

| Work item | Completed evidence | Remaining boundary |
| --- | --- | --- |
| Bitmap rank native execution | 42,528 actual calls and complete saved replay | Default-kernel routing and full Linux bounds |
| Public bitmap runner | Both rank and replacement registered in shared29; 69,152 public-route calls; all 280 historical controls pass | Additional bitmap components and whole-kernel integration |
| Shared29 original stream archive | All four original streams, 130,164,968 raw bytes, and portable numerical replay of all observations/events | Earlier private campaigns keep their own archive obligations |
| Byte/string and intrusive-list primitives | Fourteen native exports; 81,729 string and 9,961 list calls; protected pages and saved replay | Additional live consumers, default selection and synchronized ownership |
| Device clear through generic HIA string object | Two-object graph, 4,048 native calls, 29 protected calls and five compiled controls; explicit runtime103 image passes its own 34 boots and six real ELF controls | Strict postqualification, full target coverage and default selection |
| Fresh runtime101 regression | Exact source `832fb7d4`, 34 actual guest boots, 1,074 syscalls, 1,068 returns and 34 saved rereads | Complete current-image 83-target matrix and candidate-specific regression |

Implementation and original records are linked from
[shared bitmap integration](native-linux-bitmap-shared-integration.md),
[byte/string primitives](native-linux-string-v1.md),
[intrusive lists](native-linux-list-v1.md),
[device/string composition](native-disk-init-device-prepare-string-v1.md), and
[runtime101 regression](runtime101-regression-20261225.md).
The [103-object device/string qualification](native-disk-init-device-prepare-string-v1-qualification.md)
has its own image, 34 boots and independent original saved replay. Host calls
and original runtime101 boots are not transferred to that image.
The whole-system, syscall, family and completeness states above are unchanged.
The current workflow contains 83 named Make targets, adding the large-directory
campaign to the historical 82-target audit. The 34 boots are cases within four
guest campaigns and are never subtracted from the target inventory.

## Checkpoint 244 — Qualify the owner/IRQ data predicate in ordinary SOURCE

The HIA IRQ eligibility entry now binds three complete readonly byte views and the actual saved IRQ register contract. It includes the full304-byte B/Q comparison, full160-byte Q/raw comparison, three-root alias support, refusal precedence, and a finite 8160-IR/1020-block/1304-load bound. Its physical origin and same-owner transaction are separate obligations.

One actual SOURCE run completed782 calls with782 normal returns,162 data-eligible outcomes and620 ordinary refusals. Three tests and22 observer controls passed. The original report and process have822 and24 independent root checks. The run had4,424,009 IR,490,630 blocks,35,692 internal calls,696,550 byte loads, zero stores and zero loans. Complete original raw semantics remain open for35,693,593 bytes and1,564 rows.

Next obligations are complete owner-plan and IRQ raw consumption, production owner capture with true resource provenance, same-transaction stability and lifetime, physical handoff and default callback integration. The prior acceptance-gate, syscall, source-family, inventory and full-Linux states are preserved.

Evidence: [root result](../validation/task-owner-irq-eligibility-v1/checkpoint-244/root-result.json), [complete row map](../validation/task-owner-irq-eligibility-v1/checkpoint-244/row-map.json), and [SOURCE qualification](../compatibility/native-task-owner-irq-eligibility-v1-source-qualification.json).

## Checkpoint 243 — Bind owner plans and close constructor raw evidence

The owner-selected-plan HIA component and its SOURCE driver are now integrated as separate, reproducible components. The 338 frozen plan inputs produced 71 complete requests and numeric physical-frame candidates, 262 ordinary refusals before any output store, and five argument-admission refusals. Every success passed the retained logical-frame gate independently. The actual 404 calls/returns, 409 observed attempts, 21,584 stores and 427 balanced loans are bound to complete input and process originals.

The earlier constructor raw-data boundary is closed: both full mixed streams, 19,967,130 bytes and 320 rows, passed the independent data consumer and original-capture checks. Its SOURCE and archive were each executed once; this checkpoint consumes those original runs.

Next obligations are the complete original owner-plan raw review, live production of the owner binding, same-generation stability of real frames and stack windows, and a same-transaction IRQ capture/return handoff. The new plan's numeric result does not establish physical provenance. The retained default callback, native/guest integration, whole-system gates, syscall rows, source-family obligations, inventory completeness and full-Linux completion remain unchanged.

Evidence: [finite root result](../validation/task-owner-selected-plan-v1/checkpoint-243/root-result.json), [row map](../validation/task-owner-selected-plan-v1/checkpoint-243/row-map.json), and [SOURCE qualification](../compatibility/task-owner-selected-plan-v1-source-qualification.json).

## Checkpoint 242 — Gate raw qualification and first constructor SOURCE

Closed within the bounded SOURCE/data scope: the selected-frame gate's complete 924-row original-data review, and the selected-request constructor's first actual 155-call SOURCE execution. Gate capture review passed 2,127 checks; root bound 21 original Git read replies and six result-materialization strings. Constructor report/process verification passed 376/24 checks with 160 attempted observations, including five real pre-entry refusals. The full original artifacts are indexed in [checkpoint 242](../validation/task-aggregate-selected-return-v1/checkpoint-242/row-map.json).

Next: preserve and independently consume the constructor's existing 320 raw rows; finish the versioned owner binding that distinguishes logical frame images, physical slot cells and real park/take frames. The existing physical dispatcher selects with f4 before park/take and f3 generation publication. Syscall/IRQ stack tops are not substitutes for per-task park/take stack tops. Native execution, owner transaction stability, actual hardware state and default integration remain separate gates. The full-Linux acceptance inventory is unchanged.

## Checkpoint 241 — Bounded HIA request construction and concrete consumer gap

The closed selected-request component now produces all 18 full-u64 fields and all 160 frame bytes in HIA. Complete size, aggregate, ledger and selected-owner preflight precedes its first store. Its success schedule is exactly 304 ascending byte stores; ordinary shape, invalid-aggregate and unsettled-owner returns leave the output unchanged. The output must be a disjoint mutable view of the full aggregate.

Both complete static results were reproduced: 14,760 source/reference checks and 7,269 independent checks. The constructor's bound is 26,147 instructions, 1,280 blocks, 3,224 loads, 304 stores and three frames. The retained gate stays at four frames; an additional caller above that gate is not qualified. Actual constructor SOURCE execution is pending the new driver.

The read-only interface audit identifies the next integration contract: the old callback consumes 1,408-byte authority plus 256-byte receipt, while this path uses 1,960-byte aggregate plus 304-byte request. A versioned consumer must bind full task identity, owner/TLS generation and frame, then reconcile the actual dispatcher's owner generation and park/take/rollback semantics. The old slot-cell return and new frame-address return are distinct. Snapshot bytes alone do not establish real CR3/TLS or protected physical origin.

Evidence: [root result](../validation/task-aggregate-selected-request-v1/static-r1/root-result.json), [row map including interface audit](../validation/task-aggregate-selected-request-v1/static-r1/row-map.json), [current qualification](../compatibility/task-aggregate-selected-request-v1-source-qualification.json). All previous whole-system, syscall and source-family status values are preserved.

## Checkpoint 240 — Selected-frame admission has an actual SOURCE result

The readonly `native_task_aggregate_selected_frame_v1` component preserves all 24 original aggregate functions and adds the selected-frame gate plus its bounded byte comparator. Its new entry uses four physical argument words. Full aggregate and ledger validation precede selected-task/TLS state and exact 304-byte request checks; all ordinary returns preserve both roots and have zero stores.

A single ordinary SOURCE process completed 462 calls and three tests with exit code 0. The report records 45 accepted frame addresses, 417 expected refusals, 439 balanced loans and eight rejected observer mutations. Root reproduced the 6,253-check source review, 7,704-check independent interface review and 8,242-check independent driver review, then bound the actual report and 13 durable process files to the issued request.

The 924 raw rows have retained original metadata; their complete archival and independent semantic replay remain pending. The next implementation is a HIA-native request constructor and its connection to the real owner-held return path. Protected physical origin, hardware TLS and default runtime adoption remain unqualified here. All 17 top-level gates, 422 syscall rows and 659 source-family statuses retain their previous values.

Evidence: [root result](../validation/task-aggregate-selected-frame-v1/source-r1/root-result.json), [complete row map](../validation/task-aggregate-selected-frame-v1/source-r1/row-map.json), [SOURCE qualification](../compatibility/task-aggregate-selected-frame-v1-source-qualification.json).

## Checkpoint 239 — Complete aggregate raw review and executed boundary cases

Both aggregate SOURCE campaigns now have complete original-data qualification: 667 original rows plus 136 boundary rows, totaling 78,282,087 bytes across five streams. The boundary run completed once with 68 calls/returns; two independent readers agree on every record and its original report. All 7,978,096 compressed bytes were retained through 126 original pages, 24 binary CREATE acknowledgements and 24 full UTF8 packet GETs. This checkpoint repairs strict eight-field stat validation without losing wide nanosecond values, and the observer error expectation that must follow the original driver's earlier instruction-bound guard. First failures and runtime recovery records remain available. Native/default-runtime integration and whole Linux acceptance remain open.

Evidence: [root result](../validation/task-aggregate-source-v1/source-boundary-r1/root-result.json), [root row map](../validation/task-aggregate-source-v1/source-boundary-r1/root-row-map.json), [root final](../validation/task-aggregate-source-v1/source-boundary-r1/root-final.json), [reading guide](../validation/task-aggregate-source-v1/source-boundary-r1/root-guide.md).


## Checkpoint 238 — Aggregate ownership SOURCE execution and reproducible tooling

The aggregate ownership HIA SOURCE run completed once with exit 0 and five passing framework tests. Complete original reports, thirteen process durable files, stream EOFs, directory inventory and stable raw metadata are qualified. The actual counters are 135 parses, 578 calls, 554 returns, 8,656,417 instructions, 382,079 blocks, 1,176,945 loads and 170,308 stores. The three raw outputs total 65,866,547 bytes; their complete byte capture and independent 667-row semantic replay remain pending. This checkpoint adds 23 repository source, tooling, test and qualification files, including the manual SOURCE CI entry and separate 34-case boundary fixture. CI and the supplement have not yet run. Historical transport failures remain in the evidence; successful writes and the SOURCE producer were not repeated. Native execution, physical ownership/reclamation and full Linux completion remain open.

Evidence: [root result](../validation/task-aggregate-source-v1/source-r1/root-result.json), [root row map](../validation/task-aggregate-source-v1/source-r1/root-row-map.json), [root final](../validation/task-aggregate-source-v1/source-r1/root-final.json).

## Checkpoint 237 — HIA wide-memory source: compiler capacity bound repaired

Selected **HIA wide-memory capacity-v2 source** is now pinned under `toolchains/hia-wide-memory-v1/`: nine source files plus the current qualification. The new ordinary-memory profile adds unaligned little-endian 64-bit load/store with full-range and borrow checks. The original 10,000-instruction compiler limit is preserved. The first candidate derived 10,026 instructions; the selected constant-emission packing proves an upper bound of **9,984**, with at least 16 spare instructions. Root reproduced **38,796** capacity checks and the independent **438 source + 4,284 mathematical** checks, with whole expected-result equality. Earlier **20,223 / 51,170** source checks and **14,751** full archive recovery checks are retained.

The new compiler body, policy, generated frame shape and native execution remain pending. The old Onto 65,536-instruction / 8,192-block workload remains blocked. Full-Linux and existing completion status fields are preserved. See the [implementation guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/hia-wide-memory-v1/source-only/README.md) and [current source qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/compatibility/hia-wide-memory-v1-source-qualification.json).

Evidence: [root result](../validation/hia-wide-memory-v1/source-only/root-result.json), [root row map](../validation/hia-wide-memory-v1/source-only/root-row-map.json), [root final](../validation/hia-wide-memory-v1/source-only/root-final.json).

## Checkpoint 236 — Complete task raw observations and aggregate-owner HIA plan

The task-slot R2 raw observations are now complete: three actual gzip files contain 624 records and 7,012,164 raw bytes. An independent data consumer verified all 535 target cases, 79 language records, ten observer refusals, exact counters, and 394 integers above the JavaScript safe range, while retaining actual entered-failure effects. This checkpoint also adds the six-file aggregate-owner HIA planner package with 1,671 reproduced static checks plus 84 root checks. Its separate SOURCE execution, physical reclamation, old selected-return integration, and native/default-runtime qualification remain pending. [Implementation and replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/task-terminal-slot-rearm-v1/source-r2-raw/README.md).

Evidence: [root result](../validation/task-terminal-slot-rearm-v1/source-r2-raw/root-result.json), [root row map](../validation/task-terminal-slot-rearm-v1/source-r2-raw/root-row-map.json), [root final](../validation/task-terminal-slot-rearm-v1/source-r2-raw/root-final.json).

## Checkpoint 235 — Consumed task-slot rearm R2 SOURCE qualification

Consumed task-slot rearm now has one completed R2 SOURCE run: 535 target cases (144 admissions, 391 refusals), 79 language fixtures and 10 observer controls, with five actual unittest methods and zero failures/errors. Root verified the exact seven staged files and eighteen complete execution originals, including the unchanged process request, 753-byte unittest log, real empty logs and all 48 collector calls. Eleven frozen source/model/fixture files and a separate current qualification bring the retained source set to 1,062 paths. The 412-check aggregate review identifies the next integration requirement: new task generations must keep copied identity, saved frame, TLS ownership and real accounting coherent. [Current qualification and limits](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/task-terminal-slot-rearm-v1-source-qualification.md). Raw-body and per-record qualifications, native/default integration and whole-Linux acceptance remain open.

Evidence: [root result](../validation/task-terminal-slot-rearm-v1/source-r2/root-result.json), [root row map](../validation/task-terminal-slot-rearm-v1/source-r2/root-row-map.json), [root final](../validation/task-terminal-slot-rearm-v1/source-r2/root-final.json).

## Checkpoint 234 — Complete Hex SOURCE raw archives

The complete Hex SOURCE raw outputs are now losslessly archived: **6 streams, 23,645,304 raw bytes, 5,744 LF rows, 1,558,772 gzip bytes, 29 original gzip pages and 9 actual binary objects**. Root replay reproduced all **513 byte checks**, including complete hashes, gzip CRC/ISIZE and LF counts. The corpus gzip is preserved in four contiguous parts; its whole Git identity is explicitly computed-only. The data-only archive process ran once and returned exit 0; the SOURCE producer was not rerun. The [archive replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/linux-hex-source-raw-archives-v1/hex59-r1/REPLAY.md) and updated [Hex qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/linux-hex-source-qualification.md) provide the reconstruction entry points. All **1,050 retained source pins** and global completion gates remain unchanged.

Evidence: [root result](../validation/linux-hex-source-raw-archives-v1/hex59-r1/root-result.json), [root row map](../validation/linux-hex-source-raw-archives-v1/hex59-r1/root-row-map.json), [root final](../validation/linux-hex-source-raw-archives-v1/hex59-r1/root-final.json).

## Checkpoint 233 — HIA Hex bounded-source execution and original evidence

The HIA Hex bounded-source increment adds 58 canonical files and retains one shared compiler lock: 59 frozen inputs / 742,311 bytes, including 23 pinned Linux reference files. Its three entry points cover low-byte hex classification, ordered hex decoding and lowercase binary-to-hex encoding with live alias effects. One actual PREP and one actual SOURCE process completed successfully; SOURCE passed 20 tests with zero failures or errors, 5,622 calls, 5,616 returns and six intentional nonreturns with their real memory effects. Root checks reproduce the complete static results and qualify the complete actual PREP/SOURCE outputs and process records. The unchanged SOURCE limits remain 65,536 instructions and 8,192 blocks per call. All 1,050 retained source pins will be checked on the final publication tree. Six raw streams account for 23,645,304 reported bytes / 5,744 LF rows; their independent full-body archive remains pending. Native, constant-time, default kernel integration and full Linux qualification remain open; the 17 global gate statuses are unchanged. See [Hex qualification](../docs/linux-hex-source-qualification.md) for the exact caller contract and evidence boundary.

Evidence: [root result](../validation/native-linux-hex-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-hex-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-hex-v1-20261223/source-r1/root-final.json).

## Checkpoint 232 — Qualified standalone Onto20 repository command

A fresh invocation of the complete repository CLI passed all 20 original Onto source tests with 78 exact inputs, zero errors and zero failures. The root verified 19 original files / 269,445 bytes / 20 pages, 366 capture checks, 38 entry checks, the unchanged 146-check SOURCE reader and 24 process checks. The 354-check static result and exact Make inverse preserve prior command bodies. Six fresh raw-file identities match the already fully archived 40,494,573 bytes and 5,415 rows through 73 explicit bindings; those existing bytes are reused. The canonical launcher, guide and standalone Make target are now available. The original performance budget remains BLOCKED, and the root Makefile, Bitremap launcher and frozen HIA inputs remain unchanged.

Evidence: [root result](../validation/linux-bitmap-onto-source-cli-v1/r1/root-result.json), [root row map](../validation/linux-bitmap-onto-source-cli-v1/r1/root-row-map.json), [root final](../validation/linux-bitmap-onto-source-cli-v1/r1/root-final.json).

## Checkpoint 231 — Complete Onto78 raw observations and independent gzip replay

The existing Onto78 SOURCE outputs now have complete lossless raw archival: 40,494,573 original bytes and 5,415 rows reconstruct from 1,837,632 gzip bytes. Root independently replayed all six complete streams with 515 original-page, binary-ACK and byte checks; 14 report/process originals passed 266 capture checks, 58 report checks and the unchanged 23-check process verifier. Nine actual binary objects preserve all compressed bytes, with ordered corpus/properties parts. Recovery retains 90 known original H records and explicitly preserves the earlier unknown goldens-read and lost ordinary Git-response boundary. No SOURCE or archive producer was restarted. All 990 retained source paths and the original Onto performance contract remain unchanged.

Evidence: [root result](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-result.json), [root row map](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-row-map.json), [root final](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-final.json).

## Checkpoint 230 — HIA bitmap_onto: actual 20-test SOURCE qualification

Qualified the frozen HIA `bitmap_onto` implementation for its 32-bit and 64-bit word models under the explicitly selected `onto-source-correctness-v1` profile. The actual isolated SOURCE run passed **20 tests / 0 errors / 0 failures**; all **78 input files / 1,554,768 bytes** retained their exact contents and modes. The implementation itself has **7 functions / 36 blocks / 210 instructions** in one HIA source file.

The root independently restored **17 complete original files / 192,502 bytes / 18 pages**, passed **328 capture checks**, replayed all **146 functional checks**, and verified **24 process checks plus 6 additional bindings**. Actual interpreter totals were **87 parses / 5,202 calls / 5,186 returns**, with all **16 controlled nonreturns** retaining their observed counters. The two original stage writes, one PREP process and one SOURCE process are bound to their immutable originals and were not repeated.

Six raw streams report **5,415 rows / 40,494,573 bytes**. Their complete before/after metadata matches the SOURCE report; the full-body archive remains a separate pending checkpoint. The original **65,536 instruction / 8,192 block** performance contract remains **BLOCKED**; this SOURCE qualification uses the explicit **524,288 / 65,536** correctness profile. Native, guest, default-runtime and full-Linux qualification remain open.

Publishes **77 new canonical paths**, preserves the shared toolchain lock and verifies **990 retained source paths**. See the [current qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/linux-bitmap-onto-source-qualification.md) for the admitted caller domain and the exact relationship to the immutable authoring snapshot.

Evidence: [root result](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-final.json).

## Checkpoint 229 — Complete bitmap_fold SOURCE originals

The six original bitmap_fold SOURCE observation streams are now retained and independently replayed in full: **46,319,143 original bytes, 3,978 LF rows and 4,463,069 gzip bytes**. Root checked all 73 fixed-version binary pages, fifteen actual binary CREATE acknowledgements and all six complete expected byte-verification results (696 checks), with 55 additional bindings to the unchanged original SOURCE identities and metadata.

The original archive process and its fourteen report/runtime files (62,866 bytes) pass 58 report and 25 process checks. Four complete gzip objects and two ordered multipart streams retain their actual publication boundaries. The original SOURCE campaign was not rerun; all 913 pinned source paths and existing Linux acceptance statuses are preserved. See the [complete archive and replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/linux-bitmap-source-raw-archives-v1/fold69-r1/README.md).

Evidence: [root result](../validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-result.json), [root row map](../validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-row-map.json), [root final](../validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-final.json).

## Checkpoint 228 — Linux bitmap_fold source20 with live overlap and complete phase records

The new 32/64-bit bitmap_fold HIA subject passes all twenty original source methods: 37 parses, 3,846 calls and 3,840 returns, plus six deliberate fuel/checked-shift nonreturns. The 69 frozen inputs retain 1,117,617 bytes, including 68 new paths and one unchanged shared lock. Complete PREP18/SOURCE17 phase captures, exact process authority, the corrected physical-log-mode reader and independent semantic/cost reviews are preserved. Full-domain bounds remain 64,273 instructions / 8,047 blocks under unchanged 65,536 / 8,192 limits. Six raw streams bind 46,319,143 bytes and 3,978 reported rows; independent full-body archival is the next data-only step. Native, guest, default-route and whole-Linux gates retain their current states.

Evidence: [root result](../validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-final.json).

## Checkpoint 227 — AndNot source outputs preserved as complete byte archives

The six existing AndNot SOURCE20 outputs now have complete lossless archives: 882,885 gzip bytes reconstruct 19,740,201 original bytes and 2,471 lines. Root independently replayed all six entire results against the original source-report identities. The evidence retains 18 original compressed pages, seven actual binary CREATE acknowledgements, 334 capture/byte checks, twelve exact metadata-pair checks, and the complete report plus thirteen durable files (63,032 bytes). Five gzip objects were created whole; corpus retains two actual parts and a computed whole identity. The one data-only archive job succeeded without rerunning SOURCE20. All 845 retained source paths and every whole-kernel, syscall and source-family status remain unchanged.

Evidence: [root result](../validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-result.json), [root row map](../validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-row-map.json), [root final](../validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-final.json).

## Checkpoint 226 — Complete bitmap source observation archives

Closed complete-byte retention for all four Bitremap adapter and six WeightAnd source streams: 22,124,489 gzip bytes recover exactly 229,604,620 original bytes and 43,460 newline-terminated records. Root and independent collector obtained identical full results for all ten files, with 2,695 archive checks, 345 original pages and 63 actual binary CREATE acknowledgements. Ordered binary parts, complete original capture capsules, source/process evidence, pinned decoders and licenses are preserved with a replay manifest. Seven gzip files have whole-blob CREATEs; three are retained as exact ordered parts with explicitly computed whole identities. This is data preservation of existing qualified source results; no source suite, native kernel or guest was rerun. All 845 retained source paths and all existing kernel gates remain unchanged.

Evidence: [root result](../validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-result.json), [root row map](../validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-row-map.json), [root final](../validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-final.json).

## Checkpoint 225 — Explicit repository bitmap source entry

Added an explicit repository Makefile, the Bitremap adapter source launcher, and usage documentation. The new launcher was executed once over the unchanged 76-source closure: all 16 methods passed, zero errors/failures, and exactly four project modules loaded. Independent replay checks 19 complete original files (751,188 bytes, 28 fixed pages), all 406 original-file checks, 144 functional checks, 78 complete-source checks, 24 process checks plus seven additional process checks, and four raw-file metadata pairs. All four raw content identities match the earlier qualified source run. The largest existing raw observation archive is still being retained separately. This increment also attaches the completed WeightAndNot SOURCE20 collector index and finite receipts. Existing kernel, syscall and native/guest statuses are unchanged.

Evidence: [root result](../validation/linux-bitmap-repository-source-entry-v1/source-r1/root-result.json), [root row map](../validation/linux-bitmap-repository-source-entry-v1/source-r1/root-row-map.json), [root final](../validation/linux-bitmap-repository-source-entry-v1/source-r1/root-final.json).

## Checkpoint 224 — HIA bitmap_weight_andnot SOURCE20

Added both HIA `bitmap_weight_andnot` word profiles with 68 canonical source files (1,346,871 bytes). One actual SOURCE20 run passed all 20 tests with zero errors or failures: 12 parses, 2,444 calls, 2,438 returns, 2,372,834 instructions, 235,312 blocks and 288,264 loads; zero stores or internal calls. The six expected nonreturns cover the frozen fuel and checked-shift controls.

The root review verified 18 complete original files (207,169 bytes, 19 fixed-version pages), 122 functional checks, 347 original-file checks, the unchanged 24 process checks and 21 additional bindings. A result-reader mismatch was corrected at four identity calls on two lines: both original log files are mode `0600`. The original reader failure, exact inverse and independent 45-check review are retained; the original producer and captured bytes are unchanged.

All 774 previously registered source paths are preserved; the retained source set now contains 842 paths. The six raw streams have complete original metadata (19,740,201 bytes and 2,471 reported rows); complete body archives remain pending. Native, boot and full-Linux gates keep their previous states.

Evidence: [root result](../validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-final.json).

## Checkpoint 223 — Qualify HIA bitmap_weight_and source controls

Adds the two HIA bitmap_weight_and word profiles and 63 exact canonical source, ABI, Linux-reference and test files. One actual SOURCE20 process passes all 20 methods with five project modules and unchanged source identities. The readonly paired-capture contract supports both 32-bit and 64-bit word profiles, full-width right offsets, low-32-bit unsigned bit counts, readonly overlap and a 32,768-bit admitted bound.

The typed interpreter records 55 parses, 5,122 calls, 5,116 returns, 5,752,718 instructions, 568,510 blocks and 699,024 loads, with zero stores or internal calls. The six expected nonreturns are two instruction-budget cases, two block-budget cases and two checked-shift mutants. Static maxima remain 64,563 instructions and 6,153 blocks within the unchanged 65,536/8,192 limits.

Root independently verifies 18 complete original files (322,207 bytes; 21 fixed-version pages), 111 frozen functional checks, 357 original-file checks, 24 unchanged process checks, 13 additional process checks and 54 raw-metadata checks. The first staging write timeout, later confirmed absence and successful fresh create remain separate. All 711 previously retained source paths are preserved; the final retained source set has 774 paths. The unchanged numeric-token reader is also exposed beside the preceding checkpoint's original-file consumers.

Six raw JSONL streams total 60,078,924 bytes by original before/after metadata, with 5,310 rows reported by the frozen source auditor. Their full-body archive remains pending. Compiler, native subject, guest and boot execution are not added by this source phase; whole-system, syscall, source-family and full Linux gate statuses remain unchanged.

Evidence: [root result](../validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-final.json).

## Checkpoint 222 — Qualify bitmap_bitremap adapter source controls

Qualifies the bitmap_bitremap adapter and its source controls with one actual SOURCE16 run: all 16 tests pass, 76 source identities remain unchanged, and four project modules execute. The eleven new canonical files preserve the two complete readonly roots, signed low-32-bit scalar normalization, eight alignment offsets, and the distinction between admitted minus-22 results and refused observations. The previously qualified 65-file HIA implementation is retained without rerunning SOURCE20.

Root independently verifies 17 complete original files (713,176 bytes; 26 fixed-version pages), 138 frozen functional checks, 368 original-file checks, 24 unchanged process checks, 12 additional process checks, and 24 metadata checks. The original preparation metadata timeout and successful later readonly recovery remain separate. All 700 previously retained source paths are preserved; the resulting retained source set has 711 paths.

Compiler, decoder, gate, guest, native subject execution, and physical-address alias execution remain unexecuted in this phase. The four generated JSONL streams total 169,525,696 bytes by original before/after metadata; their 38,150 rows and Git identities remain report values, and full-body archival is pending. Existing native, boot, concurrency, upstream-test, workload, and full Linux completion gates retain their prior status.

Evidence: [root result](../validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-result.json), [root row map](../validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-final.json).

## Checkpoint 221 — Retire the duplicate Pos native execution plan

Retires the unexecuted private Pos BUILD/HOST/SAVED plan after reproducing 829 shared29 equivalence checks and 114 complete original Git request/response serializations. The separately published shared route records 5,316 cases across eight offsets: 42,528 native calls, 21,264 per export, and 42,528 saved observations rechecked. All 72 original Pos sources remain byte-identical; 59 enter shared BUILD and 13 remain supporting files. A fresh 163-path comparison binds these sources and shared reports to the current main tree.

The private PREP remains FAILED due to its original syntax error, and its two-byte repair remains unexecuted. This change adds the reviewed retirement record and preserves all 700 source paths. It does not repeat native execution or claim new reads of the shared binary/gzip bodies or process authority artifacts; the original retention gap remains explicit.

Evidence: [root result](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-result.json), [root row map](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-row-map.json), [root final](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-final.json).

## Checkpoint 220 — Qualify HIA bitmap_bitremap source controls

Qualifies the two HIA bitmap_bitremap word profiles with the actual independent SOURCE R2 run: 20 tests, zero failures/errors, 65 unchanged source inputs and five executed project modules. Root independently reproduces all 146 frozen functional checks and 24 original process checks, verifies all 17 complete files (183,490 bytes; 18 fixed-version pages), and checks all 73 original H response records. The 64 new canonical paths retain the existing toolchain lock and all 636 previously pinned source paths.

The original failed R1 auditor run, its five refused traceback self-reads, the unchanged PREP/old-auditor binding, and the separately installed one-expression R2 repair remain distinct. The six JSONL bodies total 119,445,223 bytes and have metadata verification only. Native adapter execution and full Linux acceptance remain open.

Evidence: [root result](../validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-result.json), [root row map](../validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-row-map.json), [root final](../validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-final.json).

## Checkpoint 219 — Replace whole-state replay and complete original log archives

The completed independent mathematical replay checks all 26,624 recorded Replace observations and 53,248 journal events across eight alignments. It retains sequential whole-word semantics, later-word alias feedback, low-32-bit counts and unmasked final-word behavior. The complete before-and-after arena comparison covers 9,165,760 bytes; every alignment preserves the same argument sequence.

Both data-only jobs exited successfully. Their 28 complete text originals total 133,519 bytes. The two original logs contain 40,192,376 bytes and are retained as 3,962,541 compressed bytes. Full decompression verifies the original SHA256, byte count, line count, terminal newline and gzip CRC32/ISIZE. Root review also verifies all 61 original fixed-version compressed pages and ten actual binary CREATE acknowledgments. The journal archive is one whole Git blob; the observations archive has nine ordered binary parts with a verified whole-byte identity.

The original SSH transport error and the separately issued successful recovery read remain available. This checkpoint adds reproducible evidence for the native qualification from checkpoint 214. It preserves the concurrent changes through 37d9b53 and all 636 tracked source paths. Default runtime, syscall completeness and full Linux acceptance retain their existing gates.

Evidence: [root result](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-result.json), [root row map](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-final.json).

## Checkpoint 214 — bitmap_replace ordinary native execution and saved readback

Qualified the frozen bitmap_replace 32/64 HIA implementation through actual PREP, BUILD, HOST and SAVED. PREP measured 125 source files, 52 parsed Python files and 9 qualified tools. BUILD completed two subject compiles and one Core admission gate, producing two exports, 672 ABI bytes and 18,353 machine-text bytes; the maximum stack frame is 22,240 bytes within the existing 65,536-byte bound.

HOST completed 26,624 machine calls across 3,328 cases and all eight byte offsets, with 13,312 calls per export. The single sealed load matched the entire compiled text. Complete root and guard comparison covered 4,582,880 bytes per state. SAVED rechecked the same calls with zero new compilers, decoders, library loads or subject calls.

The 87 complete original files total 2,656,250 bytes and include all 52 process durable files. Eleven independently captured opaque artifact paths are backed by eight original binary Git CREATE acknowledgements. Collector recovery and unknown transient receipts remain explicitly recorded. The 40,192,376 raw log bytes retain exact HOST/SAVED metadata; full archival and independent numerical replay remain pending.

All 607 existing source/test/reference paths are retained. Global source-family, syscall and gate statuses retain their previous values; default runtime integration, inventory completion and full rewrite completion remain false.

Evidence: [root result](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-result.json), [root row map](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-row-map.json), [root final](../validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-final.json).

## Checkpoint 213 — bitmap_pos_to_ord native adapter source controls

Qualified the bitmap_pos_to_ord native adapter's 72-file source snapshot, retaining all 61 previously qualified files and adding 11 adapter, control, fixture and documentation paths. The actual PREP and SOURCE16 runs succeeded; all 16 tests passed with 0 errors and 0 failures across 4 project modules and 42,528 corpus observations. Independent root checks passed 166/132 functional assertions and 26/26 process assertions. All 34 original files (1,592,172 bytes) are preserved through complete captures: 25 actual fixed-version binary pages and 30 actual batch-read files, with both 13-file process directories retained. The initial staging ENOSPC and successful exact-request retry remain recorded; the cause is unestablished and no cleanup was performed. Four raw streams have verified metadata totaling 83,879,238 bytes and 44,136 reported rows; their full bodies await archival. Ordinary native compilation, machine-code execution and guest qualification remain pending for this component. All 607 tracked source paths and all whole-kernel acceptance states are retained.

Evidence: [root result](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-final.json).

## Checkpoint 212 — bitmap_replace native adapter source controls

Qualified the bitmap_replace native adapter's 64-file source snapshot, retaining all 53 previously qualified files and adding 11 adapter, control, fixture and documentation paths. The actual corrected PREP and SOURCE16 runs succeeded; 16 tests passed with 0 errors and 0 failures across 4 project modules and 26,624 corpus observations. Independent root checks passed 118/115 functional assertions and 26/26 process assertions. All 34 original files (1,394,161 bytes) are preserved through exact complete captures, including both 13-file process directories and explicit empty SOURCE stdin. The original failed R1 preparation, narrow guard fixes, complete inverses and reader diagnostics remain available. Four raw streams total 39,189,658 bytes and 28,035 reported rows; full raw bodies await archival. Ordinary native compilation, machine-code execution and guest qualification remain pending. All 596 tracked source paths and all whole-kernel acceptance states are retained.

Evidence: [root result](../validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-result.json), [root row map](../validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-row-map.json), [root final](../validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-final.json).

## Checkpoint 211 — bitmap_pos_to_ord source implementation and 20 controls

The `bitmap_pos_to_ord` implementation and its bounded source controls are qualified. This checkpoint adds **60 source, test and reference files** and retains the existing compiler lock, for **61 exact source files and 1,386,853 bytes**. The two HIA functions contain 38 blocks and 250 instructions. The read-only interface counts set bits strictly before a set position, preserves the `-1` missing-position result separately from `-22` admission refusal, and enforces the fixed 4,096-byte / 32,768-bit bounds.

The unique PREP and SOURCE20 processes both complete successfully. All **20 tests pass**, including 128 literal cases. Root verifies **420 PREP functional checks, 143 SOURCE functional checks and 50 process checks**. Complete original capture covers 35 files, 998,609 bytes and 47 fixed-version pages. Both staged-part versions are matched without rounding their original metadata words. SOURCE retains its original omitted CPU and stdin fields and twelve durable files.

The source VM records **67 parses, 6,886 calls, 6,880 returns, 2,539,357 instructions, 252,790 blocks and 207,634 loads, with zero stores**. Six classified nonreturns are retained in those totals. The maximum ordinary path is 46,224 instructions and 4,115 blocks, within the unchanged 65,536 / 8,192 limits. Static source, outer-program, reader and staging reviews remain separately reproducible from their complete frozen inputs.

The six raw streams total 37,029,534 bytes; their complete original metadata is retained and their full-body archive is pending. Native adapter qualification is the next implementation step. This checkpoint adds no machine-code compilation, native subject call or guest execution. All 585 tracked source paths are checked in the final tree; whole-kernel family, syscall, gate and completion states are preserved.

Evidence: [root result](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-final.json).

## Checkpoint 210 — bitmap_cut complete original-log archive

The qualified `bitmap_cut` native run now has a complete archive of both original logs: **45,200,408 raw bytes**, stored as two gzip files totaling **1,779,056 bytes**. The isolated archival process counts **72,704 journal rows and 36,352 observation rows**, verifies the complete decompressed identities and CRC values, and compares every decompressed byte directly with the original file descriptor.

Root verification passes 257 static checks, 26 archive checks and 25 process checks. The complete original record set comprises 16 files, 1,837,001 bytes, 42 fixed-version pages and 74 file responses. All 81 collected read-only requests are bound to their exact originals. Both compressed Git objects have actual create acknowledgments, supported by complete reversible opaque transport readback. The collector's later tool reset and the finite recovery records are retained explicitly.

Independent mathematical reanalysis of individual log rows remains open. This data-only phase adds no compiler, decoder, subject execution or guest run. All 525 tracked source paths and the whole-kernel acceptance states are retained.

Evidence: [root result](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-result.json), [complete row map](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-final.json), [journal archive](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/journal.jsonl.gz), [observation archive](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/observations.jsonl.gz).

## Checkpoint 209 — bitmap_cut four-phase ordinary-native qualification

The 32-bit and 64-bit `bitmap_cut` exports now complete the actual PREP, BUILD, HOST and independent SAVED phases. Two subject compilations and one admission gate produce 38,466 bytes of machine text; the maximum 28,768-byte stack remains within the existing 65,536-byte budget. One sealed library load completes **36,352 calls across 4,544 cases and eight offsets**. The independent saved pass rechecks every call with no additional compilation, decoding, library loading or subject calls.

Root verification covers 428 functional checks and 100 process checks. All 87 critical, binary and durable original files are preserved: 2,953,558 bytes, 116 fixed-version pages and 290 original file responses. The 11 binary artifacts total 778,234 bytes, bound to eight distinct actual Git create acknowledgments and the complete original reversible binary transport. Four original read-only preparation errors remain in the evidence; no producer was rerun.

The two raw observation logs total 45,200,408 bytes. Their complete metadata remains unchanged across HOST and SAVED; full log archival and independent newline enumeration are the next evidence boundary. All 525 tracked source paths are retained. The shared runner, public component registration and whole-kernel acceptance statuses remain unchanged.

Evidence: [root result](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-result.json), [complete row map](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-row-map.json), [root final](../validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-final.json).

## Checkpoint 208 — bitmap_replace SOURCE20 closed; native and raw archive boundaries remain

The actual PREP and SOURCE processes qualify both `bitmap_replace` exports against the unchanged 53-file source set. Twenty tests pass. Root review records 411 PREP and 131 SOURCE functional checks, three complete original-version checks, and 25 process checks per phase. The 35 original critical/durable files total 1,550,849 bytes, 54 fixed-version pages and 124 complete original file responses. Complete execution identities, raw metadata pairs, exact reader corrections and preimages are preserved.

The source VM records 83 parses, 6,104 calls and 6,098 returns. The six controlled nonreturns comprise two checked-shift mutations and four explicit fuel checks; their work is already included in the reported totals. The maximum ordinary path stays at 55,353 instructions and 5,135 blocks under the existing 65,536/8,192 limits. No producer rerun or limit change was used.

Remaining boundaries for this leaf: native adapter qualification, actual native execution, and complete archival plus independent mathematical review of the six original logs (86,493,592 bytes). All 473 earlier tracked source paths are unchanged, with 52 newly qualified paths added. Global family, syscall, gate, inventory, shared-default-runtime and full Linux acceptance states are retained.

Evidence: [root result](../validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-result.json), [row map](../validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-row-map.json), [source original review](../validation/native-linux-bitmap-replace-v1-20261223/source-r1/source/root-review.json), [root final](../validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-final.json).

## Checkpoint 207 — Arr64 original-log archival

The qualified Arr64 ordinary-native run now has a complete lossless archive of its original journal and observations: **105,021,888 original bytes**, stored as two gzip files totaling **1,507,830 bytes**. The dedicated isolated data-only job verified the complete decompressed byte identities, CRC values and all **44,544 journal rows / 22,272 observation rows**.

Root verification passed **18 archival checks and 25 process checks**. Both compressed bodies and all 14 original text records were read completely with stable before/after versions: **16 files, 38 fixed-version pages and 70 original file responses**. Actual Git create ACKs match the complete compressed bytes; a reversible archive of the complete original transport also passed full text Git readback. The text-only Git interface cannot directly return binary bodies, and its original error is retained with the evidence. The original start timeout and the successful reconciliation using the exact same request and idempotency key are preserved.

This commit adds archival data and evidence. All **473 tracked source paths** stay unchanged. Independent mathematical reanalysis of the raw rows remains pending; the archival job executes no project imports, compilers, decoders, subject calls or guests. Existing source-family, syscall, gate and full-Linux completion states remain unchanged.

Evidence: [root result](../validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/root-result.json), [complete row map](../validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/root-row-map.json), [journal gzip](../validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/journal.jsonl.gz), [observations gzip](../validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/observations.jsonl.gz).

## Checkpoint 206 — bitmap-cut adapter SOURCE16

The single-arena bitmap-cut adapter now passes all 16 source control tests over 58 exact inputs and four imported project modules. The change adds 11 adapter, fixture and test paths while retaining the previous 47 qualified inputs and all 462 previously tracked source paths. All 473 tracked source paths are checked in the resulting Git tree.

PREP and SOURCE each pass 109 root functional checks and 25 process checks. The complete 34 original files total 1,248,766 bytes; exact root-issued requests are retained separately. Controls cover genuine partial and exact overlap, original duplicate-case ordering, three raw 64-bit scalar carriers, packed source/destination offsets, 128 complete-arena literal cases, and unchanged memory for refused inputs.

The original SOURCE16 report records 36,352 synthetic, 1,024 golden, 80 refusal and 336 domain observations. Their four raw bodies total 38,192,036 bytes and still require full-body archival and independent mathematical reanalysis. This adapter run invokes no subject compiler, native subject call, guest or earlier SOURCE20 interpreter run. Ordinary native execution is the next qualification stage; shared/default runtime integration and whole Linux acceptance remain unfinished.

Evidence: [`root-final.json`](../validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-final.json), [`root-result.json`](../validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-result.json), and [`root-row-map.json`](../validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-row-map.json).

## Checkpoint 205: bitmap array64 ordinary native passed

PREP, BUILD, HOST and SAVED pass for four array64 FROM/TO exports with 32/64-bit bitmap-word profiles. The original HOST executes 22,272 calls over 2,784 cases and eight alignment offsets; SAVED rechecks all 22,272 calls without new subject execution. Original compiler output is 16,192 text bytes with 1,312 ABI bytes; maximum stack use is 11,056 against the unchanged 65,536 limit.

The root review retains 448 functional and 100 process checks, 88 complete original records and eight actual binary-object acknowledgments. PREP measures 123 sources; 122 match current main exactly and one explicitly isolated runner override leaves the live shared runner unchanged. All 462 tracked source paths are retained.

The two original HOST streams, totaling 105,021,888 bytes, retain unchanged metadata after SAVED. Full raw-body archival, independent newline enumeration and separate mathematical reanalysis remain open. The existing whole-Linux inventory, default runtime integration, architecture and syscall obligations are unchanged. See [root result](../validation/native-linux-bitmap-arr64-v1-20261223/native-r1/root-result.json) and [complete source and evidence map](../validation/native-linux-bitmap-arr64-v1-20261223/native-r1/root-row-map.json).

## Checkpoint 204: bitmap array32 ordinary native passed

PREP, BUILD, HOST and SAVED pass for four array32 FROM/TO exports with 32/64-bit bitmap-word profiles. The original HOST completes 22,272 calls at eight offsets, and SAVED rechecks all 22,272 without another subject execution. BUILD has 16,192 machine-text bytes, 1,312 ABI bytes and 11,056-byte maximum stack under the existing 65,536-byte bound.

The [complete evidence](../validation/native-linux-bitmap-arr32-v1-20261223/native-r1/root-result.json) preserves 88 original file records, eight actual binary objects and 511 root checks. The two HOST streams total 105,016,544 bytes and still require full-body archival; derived row counts are distinguished from independent newline enumeration. Four supplementary BUILD receipt operations remain explicitly unknown after the prior runtime reset, while all original BUILD file bytes and eight binary creation acknowledgments are retained.

Shared/default-runtime integration, the complete syscall and source-family obligations and all 17 whole-system gates remain at their existing statuses. The final publication revalidates the existing 462 source paths.

## Checkpoint 203: bitmap_cut SOURCE20 passed

Added 46 frozen source, test, reference and documentation paths. The 47-file input set passes all 20 original methods with 6,418 HIA interpreter calls, 6,412 returns and six classified control nonreturns. Actual worst-path work is 64,503 instructions/5,509 blocks; shared 16-parameter bounds and 65,536/8,192 fuel budgets remain unchanged. The complete publication tree retains 462 source paths.

The next component gate is ordinary native compilation, HOST execution and saved readback. Six SOURCE streams totaling 40,010,747 bytes remain pending full-body archival. Root reviews, complete original output/process captures and the explicit read-response reset gap are retained in the [checkpoint evidence](../validation/native-linux-bitmap-cut-v1-20261223/source-r1/root-final.json). Whole-system acceptance and the family/syscall/gate inventory retain their existing statuses.

## Checkpoint 202 — predicates ordinary native R2 completed

The already source-qualified HIA predicates completed four distinct actual stages: PREP measured 126 source files, 52 parsed Python sources and nine qualified tool files; BUILD qualified twelve exports; HOST completed 90,528 calls; SAVED checked all 90,528 stored calls without a new compiler, decoder, library load or subject call. The native word profiles are 32 and 64 bits, executed in the recorded x86-64 host ABI.

The root checks comprise 185/221/34/7 functional checks and 23/25/25/25 process checks for PREP/BUILD/HOST/SAVED. Ninety-one complete original records total 3,969,497 bytes. Eight original binary Git objects are attached with verified original bytes and actual create acknowledgments. Three BUILD log paths explicitly reuse donor object bytes after independent matching metadata; they are not presented as separately paginated bodies.

The two HOST streams total 228,032,512 bytes. Their complete body archive remains open; successful on-host saved readback does not close that archive task. The original R1 compile failure and unexecuted R1 later stages remain in the lineage. Ten supplemental Arr64 SOURCE16 evidence files, including checkpoint 201's actual publication receipt, are added without repeating its successful producer.

No source-family, syscall, whole-system gate or completion flag is promoted. All 416 retained source paths remain exact. See [root result](../validation/native-linux-bitmap-predicates-v1-20261223/ordinary-native-r2/root-result.json) and [row map](../validation/native-linux-bitmap-predicates-v1-20261223/ordinary-native-r2/root-row-map.json).

## Checkpoint 201 — Arr64 adapter source qualification

The unique SOURCE16 job `1a2ab8ac814-d253-23282` passed 16 tests with zero failures or errors. PREP and SOURCE bind 69 exact files, including 58 retained qualified inputs and 11 new adapter files. Existing family, syscall, gate and completion states are preserved.

Root verification covers 120 functional checks, 25 process checks and the complete original source report, inputs, inner streams, 13 durable files and issued request. Reported streams total 23,985 observations; the 88,272,387 raw body bytes remain an explicit archival follow-up. Ordinary native validation of this adapter remains open. Evidence: [validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-source-review.json](../validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-source-review.json).

## Checkpoint 200: Arr32 adapter source qualification

**Closed:** the bitmap/arr32 adapter completes SOURCE16 with exit 0, sixteen successful methods, no failures/errors, 66 unchanged source identities and four project modules. Root verifies 117 functional and 24 process checks. Eighteen complete original files total 608,557 bytes, including the complete report, input manifest, inner logs, original issued/start record and all thirteen process durable files with explicit empty stdin.

The new adapter keeps readonly source and independent destination buffers, full supplied extents, raw-u64 count carriers and complete guarded allocations. Its four observation streams contain 22,272 synthetic records, 1,024 goldens, 65 refusal records and 624 domain records. The publication adds eleven files, preserves all 55 original component inputs and verifies 405 retained source paths in the final tree.

**Remaining:** ordinary native compilation, native execution and saved-result verification for this exact Arr32 tuple; complete archival of the 88,253,539-byte source observation corpus; other native campaigns, integrated boot/guest validation and full Linux replacement. Historical failures and receipt gaps remain explicit. Source-family, syscall and whole-gate status values are unchanged; full-rewrite, default-runtime and inventory completion remain false.

Evidence: [root result](../validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-result.json), [original source review](../validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-source-review.json), [publication map](../validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-row-map.json).

## Checkpoint 199: predicates R2 adapter source qualification

**Closed:** the new adapter controls now execute successfully against the actual SOURCE57 R2 source tuple. The unique SOURCE16 job completes with exit 0, 16 successful methods, no failures/errors, all 68 source identities unchanged and four imported project modules. Root's 126 functional and 24 process checks bind the original report, inputs, exact request, nonce, digest and complete EOF streams. All 13 process durable files, including empty stdin, are fully captured; the independent collector contributes 122 checks.

The commit changes three existing source files and preserves the other 65 adapter inputs. Retention verification includes 394 source paths; eleven existing adapter support files are newly included in that checklist. These are not eleven newly added source files.

**Remaining:** ordinary native compilation/execution against this exact tuple, complete archival of the 219,242,471-byte four-stream source observation corpus, the other component native campaigns, privileged boot/guest integration and full Linux replacement. The old native R1 compilation failure and receipt gaps are retained. Full-rewrite, default-runtime and inventory completion remain false; no family, syscall or gate status is promoted by this source-control run.

Evidence: [root result](../validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r2/root-result.json), [original source verification](../validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r2/root-source-review.json), [publication map](../validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r2/root-row-map.json).

## Checkpoint 198 — bitmap/arr64 source behavior

The four new conversions cover both directions and both bitmap word widths.
Admission checks preserve distinct complete array and bitmap extents, low-32-bit
count normalization, bounded refusals, zero-count behavior, tail clearing and
unchanged suffixes. All 20 source tests passed on the exact 58 inputs after the
preexecution correction of 20 short-buffer literal extent pairs. The earlier
unexecuted source bundle and complete correction history remain identifiable.

[Checkpoint 198 result](../validation/native-linux-bitmap-arr64-v1-20261223/source-r2/root-result.json) records
2,182,198 interpreter instructions, 417,641 blocks, 275,210 loads and 319,848
stores. Root verifies all original PREP/SOURCE process bodies and both complete
reversible SOURCE capsules, including 766 original numeric lexemes. Six original
streams totaling 54,202,898 bytes still need full archival; ordinary native
execution is the next qualification stage. Seven completed Arr32 collector
records are added without changing its original 55-file tuple. The existing
source, syscall and system-gate inventories remain unchanged.

## Checkpoint 197 — bitmap/arr32 source behavior

The four new conversions cover both directions and both 32-bit/64-bit bitmap
word profiles, with independent per-bit comparisons, separate full extents,
tail clearing, unchanged suffixes, low-32-bit count normalization and bounded
refusals. All 20 source tests passed over the exact 55 inputs. The complete
13-file PREP and 12-file SOURCE process captures, original starts and EOF streams
are retained. Root verifies 78 result checks, 24 SOURCE process checks and 1,038
original numeric lexemes through reversible source evidence projections.

[Checkpoint 197 result](../validation/native-linux-bitmap-arr32-v1-20261223/source-r1/root-result.json) records
2,205,814 interpreter instructions, 418,662 blocks, 292,270 loads and 320,584
stores. Six original streams totaling 55,043,079 bytes still need full archival;
ordinary native execution is the next qualification stage. The existing source,
syscall and system-gate inventories are unchanged.

## Checkpoint 196: Preserve predicates R2 source evidence with explicit archive gaps

The actual R2 SOURCE20 evidence is now public through lossless labelled
projections: 200 root data checks, 12 whole-original reverses, 1,698 exact
numeric tokens and all 57 source bindings. Eleven actual Git create/full-GET
pairs are retained. The original0600 issued-record mode, collector correction
and read-transport interruptions remain recorded. See the
[archive review](../validation/native-linux-bitmap-predicates-v1-20261223/source-r2/collector-r1/root-review.json).

Complete original process archival, the six raw JSONL streams totalling
166,314,652 bytes, the new adapter16 and ordinary native phases remain pending.
This evidence-only checkpoint changes no source, execution or acceptance state.

## Checkpoint 195: Predicates source arity repaired; native qualification pending

The old weight functions exceeded the fixed compiler's 16-value block/edge
limits. Eight exact source replacements remove five carried constant slots in
each weight function, establish at most 15 typed parameters / 16 physical words,
and preserve all other predicate functions and public signatures. Fresh PREP
and SOURCE20 pass with 20 tests and unchanged source budgets. The original
native R1 failure remains distinct from this source-only result.

Remaining work is the fresh 16-control adapter, ordinary native build/host/saved
phases on the new tuple, complete SOURCE process evidence archival and the
166,314,652-byte original JSONL archive. Root verified all 57 executed inputs,
76 source-result checks, and the PREP 13 durables / 24 process checks / 74 gates.
[Root publication evidence](../validation/native-linux-bitmap-predicates-v1-20261223/source-r2/root-final.json)
binds this source repair. All existing kernel acceptance counts remain unchanged.

## Checkpoint 194: Shift SOURCE20 evidence and remaining native work

The four bounded HIA bitmap shift exports have passed the original 20-method source-model and typed-interpreter suite. Root confirms all 52 frozen source identities, 39 complete original records, both original starts and the unchanged 65,536-instruction / 8,192-block budgets. All 18,348 VM calls, 18,336 returns and twelve controlled nonreturns are preserved. The exact qualified input pool includes 51 new source paths and one retained profile.

Complete original small logs total 1,729,567 bytes; 83,437,806 bytes of corpus, golden and property observations still require archival. Six public projections have complete positional inverses and preserve all original numeric lexemes. The failed whole Git-receipt reads remain recorded alongside the verified three-part reconstruction.

Remaining work for this slice includes the native adapter qualification, ordinary native build/load/observation checks and integration with kernel callers. Static block and jump parameter counts fit the existing compiler cap; this does not advance the native execution gates. Source-family obligations remain 4 IN_PROGRESS / 655 NOT_IMPLEMENTED, syscall rows 41 IN_PROGRESS / 381 NOT_IMPLEMENTED, and whole-system gates 13 IN_PROGRESS / 4 NOT_IMPLEMENTED. Full rewrite and default-runtime completion remain false. [Root result](../validation/native-linux-bitmap-shift-v1-20261223/source-r1/root-final.json) and [complete original review](../validation/native-linux-bitmap-shift-v1-20261223/source-r1/root-original-review.json).

## Checkpoint 193: Bulk R2 HOST archive and mathematical verification

The existing Bulk R2 HOST observations now have a complete lossless archive and a passing independent integer verifier. The archive preserves 67,522,400 raw bytes as 930,983 compressed bytes across three actual binary Git objects. All 15 original compressed pages and the complete file hashes were verified; the producer also decompressed both files and matched the original bytes, hashes and row counts.

The verifier checked all 24,048 observations and 48,096 paired journal events across eight alignments, including 9,616 admitted outcomes and 14,432 refusals. Complete roots and guards account for 9,666,800 bytes per state, or 19,333,600 bytes across before and after. No new native execution was performed. Root checked 30 complete original records, both starts, 26 durables, 54 process conditions and 29 result conditions. The two report projections retain all 163 original numeric tokens.

Evidence: [root result](../validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/root-final.json), [root original review](../validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/root-original-review.json), [archive and reconstruction instructions](../validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/README.md). The 165 parent source paths and all whole-kernel acceptance statuses are preserved.

## Checkpoint 192: bitmap complement SOURCE20

The bounded 32-bit and 64-bit bitmap-complement implementation now has 52 frozen inputs and 20 passing original source-control methods. It complements the entire rounded storage-word extent, including final-word padding, within 4,096-byte captured roots. The interpreter recorded 6,266 calls and 6,260 returns; the six nonreturns are the expected instruction-fuel, block-fuel and checked-shift refusals.

Root verification covers 39 complete original files (1,643,194 bytes / 57 pages), both original starts, 25 durable process files, 48 process checks, 149 functional checks and all 52 source identities. Six labelled public projections preserve 2,234 numeric tokens, with three withheld request tokens retained as strings. The three smaller original streams, 556,956 bytes and 178 rows, are published. The remaining 26,959,045 raw bytes still require complete body archival. Native machine execution and whole-kernel acceptance remain open.

Evidence: [root result](../validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-final.json), [complete root review](../validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-original-review.json), [exact publication map](../validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-row-map.json).

## Checkpoint 191: predicates HIA native-adapter source controls

The predicates adapter now has an actual PREP and SOURCE16 PASS over 68 frozen source files: 57 preserved files and 11 new files. All 16 tests passed, covering 90,528 synthetic observations, 1,536 fixed goldens, 104 refusals and 1,368 domain observations for 12 readonly exports. Root checked 37 complete original files, both original starts, 26 durable files, 48 process checks, 154 functional checks, and all 68 source identities.

The public report projections retain all 2,144 original numeric tokens with exact reversible string substitutions. The complete 150,733-byte refusal stream is published; three larger source streams totaling 219,091,738 bytes still require complete body archival. The existing external bundle write-response gap is retained. Ordinary native execution remains the next qualification stage. The shared runner and all global acceptance statuses are unchanged.

Evidence: [validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-final.json](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-final.json), [validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-original-review.json](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-original-review.json).

## Bulk bitmap ordinary native qualification — checkpoint 190

[Root review](../validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/root-final.json) binds six zero/fill/copy exports, 24,048 real calls and 24,048 saved-result checks. The complete tested closure has 111 sources, 52 parsed Python files and nine fixed tool artifacts. Both compiler output objects match; the full object/linked/decoder code is 11,182 bytes, with 1,952 unchanged ABI bytes. Root verifies 91 complete original records (2,609,539 bytes / 118 pages), four original starts, 52 durables, 102 process checks, 48 functional checks and eight actual binary uploads.

The R1 failure is retained with its own 16 originals (1,138,189 bytes / 30 pages) and 25 root failure checks. R2 corrects its two stale preparation paths. All five numerical report projections reverse to complete original bytes; 1,873 numeric lexemes and 12 operational-node numeric lexemes remain exact. The raw HOST streams total 67,522,400 bytes and await their separate lossless archive and independent-mathematics publication. This checkpoint changes no shared runner, compiler, default runtime, syscall or whole-system acceptance status.

## Binary HOST archival and independent mathematics — checkpoint 189

[Root evidence](../validation/native-linux-bitmap-binary-v1-20261223/ordinary-native-r1/host-followups-r1/root-final.json) now binds the complete ordinary HOST records: 251,441,408 uncompressed bytes / 111,360 rows, eight actual Git gzip parts / 3,140,223 bytes, 37,120 independently checked observations and 74,240 journal events. The verifier examines complete roots and guards before and after each call (79,001,344 bytes) and the same ordered arguments across all eight alignment passes.

Root independently checks 30 complete logical originals (221,961 bytes), 26 durables, two original starts, 52 process checks, eight result checks, 49 original compressed pages and 32 publication rows. Ten complete private capture capsules total 4,770,364 bytes. The original numerical report is unchanged. The archive producer's full decompression checks and root's original-byte/metadata/upload checks remain separately attributed. The one retained transport read error and its exact-page recovery did not restart a producer. This follow-up changes no source, shared runner, runtime integration, syscall or whole-system acceptance state.

## Bitmap binary: actual ordinary native qualification

The [four-phase root record](../validation/native-linux-bitmap-binary-v1-20261223/ordinary-native-r1/root-final.json) closes ordinary native qualification for eight explicit 32-bit/64-bit AND, OR, XOR and ANDNOT exports. PREP preserves the 112-source closure and nine qualified tool artifacts; BUILD produces matching HIA compiler objects and admits their unchanged complete text. HOST passes 37,120 calls at eight alignments, comparing 39,500,672 bytes of whole roots and guards. SAVED rechecks the same 37,120 records without compiling, loading or calling a subject.

Root review verifies 52 complete process durable files, all four original launch responses and 91 complete original files totaling 3,152,955 bytes. Five labelled public projections preserve 1,970 original numeric tokens and retain the 12 withheld operational-node tokens explicitly as strings. All eight published binary objects have complete original bytes and actual create acknowledgements. Their 2,592 ABI bytes and 39,040 text bytes remain identical between the original object and linked ELF.

This checkpoint leaves all 17 whole-system gates, 422 syscall rows, 659 source-family statuses and both completion flags unchanged. The live shared runner remains unchanged. Raw-body archival and the independent mathematical verifier have separate evidence records; default-runtime, guest and whole-kernel integration remain acceptance work.

## Bitmap predicates: actual SOURCE20 over 57 frozen files

The [root publication](../validation/native-linux-bitmap-predicates-v1-20261223/root-final.json) records the twelve readonly empty/full/equal/intersects/subset/weight exports across 32-bit and 64-bit word profiles. All 20 frozen tests passed with zero errors or failures. The 57-file tuple includes 56 new paths and one unchanged toolchain lock; all final source identities match the actual PREP, outer SOURCE and inner suite snapshots.

The actual six streams contain 11,316 corpus rows, 1,536 goldens, 24,492 property rows, 90 semantic-mutant rows, 36 parser refusals and 784 observer/pin refusals. The VM records 37,482 calls and 37,446 returns with zero stores/internal calls. Root verifies both original starts, all 25 durable files, 37 complete original file records and all six lexical projection inverses. The 10,000-byte parser stream is archived completely; the other 166,328,407 bytes retain stable original metadata and remain pending transfer. Native adapter, build, host and saved qualification are subsequent work. Whole-gate, syscall and source-family statuses are unchanged.

## Bulk native adapter: actual SOURCE16 and retained failure history

The [R3 publication](../validation/native-linux-bitmap-bulk-v1-20261223/adapter-source-r3/root-final.json) closes the adapter source-control failures for the six bitmap zero/fill/copy exports. R1 failed during preparation; R2 completed 14 methods and reported two KeyErrors. R3 fixes those two flat-lock readers and their inverse fixture, and all 16 original methods now pass.

The measured source tuple contains 50 files, including 11 new adapter/test paths and all 39 retained core paths. The successful campaign records 24,048 synthetic observations, 1,152 goldens, 432 refusals and 976 domain controls. Both original starts, all 26 durable process files and complete result projections are retained. The 54,183,530 bytes of raw records still require archival. Ordinary native execution and shared integration remain open; no family, syscall or whole-system gate changes state.

## Range native records and independent mathematics

The [completed follow-up](../validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/host-followups-r1/root-final.json) closes the range HOST raw-record archival and independent mathematics checks. All 203,003,592 original bytes and 391,200 rows are preserved as 11 actual Git gzip parts; the archive job verifies complete decompression. The independent verifier checks every one of the 130,400 observations and 260,800 journal events, including all eight argument/label streams and the complete before/after roots and guards.

The root review verifies the 16 original capture capsules, both issued process envelopes, 26 durable process files, both result reports, all 73 original compressed pages and all 11 actual binary create acknowledgements. Original transport diagnostics remain recorded. These data-only jobs do not repeat native calls or promote a syscall, subsystem or platform gate. Shared integration and guest qualification remain separate open work.

## Checkpoint 184: bitmap binary native-adapter source controls

Eleven adapter source paths are added for the eight bitmap AND/OR/XOR/ANDNOT exports, retaining the 40 original qualified paths. Actual SOURCE16 passes all 16 tests: 37,120 synthetic observations, 1,536 fixed goldens, 70 refusals and 1,344 domain checks. The [root publication](../validation/native-linux-bitmap-binary-v1-20261223/adapter-source-r1/root-final.json) binds 51 measured files, four functional modules, 26 original process files, both original starts and complete report projections.

Native build, loading and calls remain the next acceptance step. The 223,792,660-byte raw archive is pending. Shared integration and whole Linux acceptance remain open; family, syscall and whole-system gate states are unchanged.

## Checkpoint 183: bitmap range ordinary native qualification

Four bitmap set/clear exports have passed actual PREP, BUILD, HOST and SAVED using the frozen 115-source private build. HOST completed 130,400 native calls over eight alignments; SAVED checked the same 130,400 records with zero new compiler, decoder, library-load or subject-call activity. The [publication record](../validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/root-final.json) links all 28 measured build artifacts, 11 acknowledged binary artifact paths and the root verification of 52 original process files through 98 binding checks.

The 115 expected main source paths, including the shared runner, retain their prior values. Original HOST raw-record archival and independent mathematical-verifier publication continue as separate phases. The historical SOURCE16 original-start gap remains recorded. Default runtime integration, syscall completion, guest acceptance and the full Linux inventory remain open; this checkpoint changes no family, syscall or whole-system gate status.

## Checkpoint 182 — bitmap-range SOURCE16 raw records published

The four raw records from the 54-input, 16-test native-adapter source campaign
are now stored as complete gzip files under
`validation/native-linux-bitmap-range-native-adapter-20261223/source-r1/raw-gzip-r1`.
The archive preserves all 176,147,859 bytes and 132,070 newline-delimited rows;
compressed size is 2,270,977 bytes. Original producer decompression, 38 complete
collector pages and four actual binary Git create responses bind the delivery.
Root checked 19 complete original file captures, 26 process bindings, 18 archive
and projection checks, and all 70 original report numeric lexemes. The 54 source
paths are unchanged. The original SOURCE16 start-response gap remains recorded;
this archive resolves the raw-record publication item. The original SOURCE20
and ordinary native HOST datasets have separate publication work. All global
source-family, syscall and gate statuses and completion flags remain unchanged.

## Linux find-bit: native execution and complete result verification

The [find-bit native campaign](../validation/native-linux-find-bit-v1-20261223/ordinary-native-r2/README.md) completed 96,224 actual calls across four exports and eight offsets. An independent integer model verified every observation, both complete memory allocations and all 192,448 journal events. The original 143.5 MB of HOST records now has a complete lossless archive, accompanied by all 28 build artifacts. The retained historical HOST start-response gap is documented with the original authority and data that remain available. Default-runtime and whole-kernel acceptance are unchanged.

## Linux bitmap binary operations: eight HIA exports

The [bitmap binary source qualification](../validation/native-linux-bitmap-binary-v1-20261223/source-r1/README.md) adds AND, OR, XOR and ANDNOT for both 32-bit and 64-bit word-value profiles. All 20 source controls passed across 40 unchanged inputs, with 15,416 typed-interpreter calls and 15,400 returns; the 16 nonreturns are explicit fuel and byte-boundary controls. The paired six-word ABI retains distinct logical-tail and return semantics. Both original process starts and full reports are retained. Complete raw archival transfer and ordinary native execution remain the next qualification steps.

## Linux bitmap range: native adapter source controls

The [range adapter qualification](../validation/native-linux-bitmap-range-native-adapter-20261223/source-r1/README.md) publishes 11 new files after all 16 actual data/ABI controls passed across 54 unchanged inputs. Four modules retained 130,400 synthetic observations, 1,024 goldens, 70 refusals and 576 domain rows. Root checked the complete original report and 13 process durable files; the independent source review completed 593 static comparisons. The original start-response retention gap and pending 176,147,859-byte raw archive are recorded explicitly. Ordinary native compilation, execution and saved-result qualification remain open; whole-system and inventory states are unchanged.

## Linux mktime64: ordinary native qualification

The [calendar helper qualification](../validation/native-linux-calendar64-values-v1-20261223/ordinary-native-r1/README.md) completes BUILD, HOST and SAVED for `native_linux_mktime64_v1` across 83 unchanged inputs. All 429 native scalar outputs and 858 call events were independently checked, including unsigned-32 intermediate overflow, high raw argument words, and 59 negative time values. Complete original observation and journal data are retained. Two identical compiled objects, one six-word ABI export and a 13,456-byte stack requirement satisfy the existing standalone bounds; shared runtime integration and whole-Linux acceptance remain open.

## Linux bitmap bulk: six HIA exports and SOURCE20 qualification

The [bitmap bulk source increment](../validation/native-linux-bitmap-bulk-v1-20261223/source-r2/README.md) implements zero, fill and copy for explicit 32/64-bit word profiles. All 20 actual source controls passed across the unchanged 39 tested inputs, with 3,006 corpus rows, 1,152 golden observations and 12,724 property observations. The six short-fuel controls explain the 16,976 calls versus 16,970 returns. All 38 new source paths are published; the [complete raw-data archive](../validation/native-linux-bitmap-bulk-v1-20261223/source-r2/raw-archive-r1/README.md) retains all 37,980,833 original bytes and 17,176 rows in six deterministic gzip files. Ordinary native qualification remains the next boundary.

## time64 arithmetic: ordinary native qualification

Normalization, addition and subtraction passed BUILD, HOST and SAVED with 4,830 actual native calls and complete original observation and journal archives. Root independently checked every signed result, expected refusal, root buffer and guard, plus all 9,660 call events. The [qualification record](../validation/native-linux-time64-arithmetic-v1-20261223/ordinary-native-r1/README.md) binds the unchanged 83 source inputs, three ABI exports and original stack budget. Guest and default runtime integration remain open.

## Find-bit captured-view adapter: source qualification

The [source campaign](../validation/native-linux-find-bit-native-adapter-20261223/README.md) adds 11 exact adapter and
control files while retaining all 41 previously qualified HIA/source inputs.
Its single SOURCE16 process passed all 16 controls with zero failures or errors;
all 52 input identities and modes remained unchanged. Root verified all 18
original files (641,376 bytes across 26 fixed-version pages) and 100 process and
semantic checks. The four-export six-word ABI retains readonly input, full-u64
size/offset carriers and an independently owned eight-byte result.

The producer retained 96,224 synthetic observations, 1,024 golden observations,
70 refusals and 672 domain observations. The complete refusal stream is archived;
116,707,788 bytes in the other three original streams still await complete
archival. This data/ABI campaign executed zero compiled subject calls. Native
BUILD/HOST/SAVED qualification and integrated-kernel acceptance remain open.
All inventory, syscall and whole-system gate states below remain unchanged.

## Bitmap range: actual SOURCE20 qualification

The [four-export bitmap range implementation](../docs/native-linux-bitmap-range-v1-source-qualification.md) passes its original 20-control source campaign. All 43 inputs retain their exact bytes and modes. The [root review](../validation/native-linux-bitmap-range-v1-20261223/source-r2/root-final-review.json) records 145 independent current checks, separately from 117 collector checks and the earlier core/PREP reviews. The campaign performs 30,896 interpreter calls, rejects all declared malformed carriers and parser controls, and distinguishes all 60 semantic mutations. Exact 32-bit unsigned-int normalization, full-word capture, pre-write interval admission and whole-root preservation on refusal are covered in both word profiles.

This increment adds source qualification and complete retention of three small raw streams. Ordinary native BUILD/HOST/SAVED, the three large original-stream archives and shared runtime integration remain open. The 659 source-family, 422 syscall and 17 whole-system gate states remain unchanged.

## Linux find-bit SOURCE20: complete six-stream archive

The [completed archive](../validation/native-linux-find-bit-v1-20261223/source-raw-xz-r1/README.md) preserves every byte of the six original SOURCE20 observation streams. Their 61,206,379 bytes and 23,606 newline records are retained in six XZ objects totaling 704,620 bytes. The original producer read and decompressed all bytes, checked SHA256, length, newline count and final newline, and preserved each input's physical version.

Root independently verified the complete 15-page binary capture and all six original base64 Git create requests and responses, together with 15 original text files totaling 79,117 bytes. Its 137 actual-result checks are separate from the collector's 92 checks and the preceding 16 static archive checks. Three complete private evidence containers retain operational originals without rewriting numeric words. The root environment did not run an independent decompressor; full decompression is evidenced by the actual producer and its reviewed source.

The original 20 source controls and all 41 tested source files remain unchanged. This closes the original-stream retention item recorded at checkpoint 170. Native object, ABI/stack, host execution and shared bitmap/cpumask integration remain open; every family, syscall and whole-system gate state remains unchanged.

## Linux find-bit v1: four exports, 20 source controls passed

The [find-bit source campaign](../validation/native-linux-find-bit-v1-20261223/source-r1/README.md) passed all **20 controls** against **41 unchanged inputs** and five loaded project modules. Its four bounded set/zero-bit search exports use 32-bit and 64-bit value profiles. Actual interpreter totals are **23,392 calls and 23,384 returns**; eight deliberately admitted instruction/block-budget failures remain explicit. The campaign records 12,028 corpus rows, 1,024 literal executions from 128 facts at eight offsets, 10,244 property observations, 42 distinguished mutations, 32 parser refusals and 236 carrier/observer/pin/fuel refusal records.

Root's **141 actual checks** verify every candidate Git object and preserve all tested source identities. Twenty original files totaling **804,070 bytes / 29 pages** are retained, including all 12 process files and the three smaller observation streams. The corpus, golden and property streams total **60,522,448 bytes** and remain metadata-only pending the separate lossless archive. The two public report projections preserve all 472 numeric tokens, including the two wide timestamp words, and invert exactly to the private originals.

This commit installs 40 new frozen source/fixture/reference paths and retains the shared toolchain lock. Native compilation, native execution and shared bitmap/cpumask integration remain open. Compiler, native subject and guest execution counts are zero; all source-family, syscall and whole-system gate statuses are unchanged.

## Reciprocal-scale adapter source qualification completed

The [reciprocal-scale adapter](../validation/native-linux-reciprocal-scale-native-adapter-20261223/source-r1/README.md) passed all 16 controls with 38 exact unchanged inputs and four project modules. Twelve frozen source/fixture paths are now published alongside all 26 retained source-component inputs. Its complete original data includes 8,097 scalar observations, 64 literal goldens, 77 adapter refusals and 1,559 domain records: 2,054,116 bytes and 9,797 rows. Root independently recomputed every scalar observation, golden answer and 1,481 numeric domain result with full-width integer arithmetic.

The [root actual review](../validation/native-linux-reciprocal-scale-native-adapter-20261223/source-r1/root-actual-review.json) contains 303 checks, including all 13 process durables and reversible public projections that preserve original numeric and timestamp text. The single original page-read failure remains in the record; the producer was not restarted.

The subsequent [ordinary native qualification](../validation/native-linux-reciprocal-scale-v1-20261223/ordinary-native-r1/README.md) now completes PREP, BUILD, HOST and SAVED. Two independent compiles produced identical 1,376-byte objects with 271 executable bytes and a 352-byte ABI; the unchanged stack rule requires 6,640 of 65,536 bytes. One sealed load returned all 8,097 calls, independently checked with exact integer arithmetic. Both complete original raw streams total 3,909,583 archived bytes; root matched all 16,194 journal events to the results. SAVED rechecked every call with zero new compiler, decoder, load or subject-call events. Root stage checks157/197/40/49 and ten final journal checks retain separate attribution. The isolated runner preserves 37 native functions and the guarded validator; the current shared27 runner and all153 published bindings remain exact. Default integration, guest behavior and all global source-family, syscall and gate obligations remain open.

## Shared27 R7 source integration completed

The [shared27 source integration](../validation/native-linux-hweight-kstrtobool-shared27-v1-20261223/source-r7/README.md) is now published with five shared runner, launcher, Make, workflow and control-file changes and 13 new documentation/fixture paths. Its actual 280-control campaign passed with zero failures and errors across 528 unchanged source inputs. It includes 24 current integration controls, 253 whole retained methods and three explicit complete parent restorations. Eleven historical report/input fixtures now use labelled public projections while preserving their original number words and historical identities.

The [root review](../validation/native-linux-hweight-kstrtobool-shared27-v1-20261223/source-r7/root-final-review.json) records 1,504 actual-result/publication checks and references the earlier 2,918 core/fixture checks. It verifies 32 complete original files (1,378,568 bytes; 49 pages), 13 process durables, all 528 source-copy identities and 89 strict JSON refusal records. Twenty-one large model streams total 1,957,091,829 bytes and remain explicitly metadata-only. No full archive is claimed for them.

The next acceptance step is the complete shared ordinary-native build and its actual dependency closure. This source campaign performed zero compiler, gate, decoder, native load/call, guest or privileged operations. Repository-wide source-family, syscall and gate statuses are unchanged.

## Reciprocal-scale original SOURCE20 archive completed

The [complete three-stream archive](../validation/native-linux-reciprocal-scale-v1-20261223/source-r1/raw-xz-r1/README.md) closes the prior metadata-only boundary for the original reciprocal-scale source campaign. Its 16,206,430 bytes and 54,721 newline-delimited records were read, compressed and completely compared after decompression by the original archiver. All 679,220 compressed bytes were transferred in 11 fixed-version pages and bound to three actual binary Git creations. The [root review](../validation/native-linux-reciprocal-scale-v1-20261223/source-r1/raw-xz-r1/root-final-review.json) contains 140 checks of the original process, complete binary bytes, public projections and all 13 durable records.

The original source campaign was not repeated. The earlier checkpoint remains as the historical record; this entry records completion of its pending archive. Native compilation and runtime qualification for reciprocal-scale remain separate subsequent steps. No source-family, syscall or whole-system gate state changes in this publication.

## Linux LCM ordinary-native qualification completed

The [LCM native results](../validation/native-linux-lcm-v1-20261223/ordinary-native-r1/README.md) now include four compiled exports and 29,760 successful native calls. A separate saved-result verifier rechecked all 29,760 calls without making new native calls. The complete build contains 28 artifacts, 9,539 native text bytes and 1,312 ABI metadata bytes; maximum decoded stack use is 15,088 bytes within the 65,536-byte reservation.

The raw host record is complete: 59,520 journal rows and 29,760 observation rows total 12,677,314 bytes, archived into 280,324 bytes of XZ. The [root review](../validation/native-linux-lcm-v1-20261223/ordinary-native-r1/root-final-review.json) records 1,150 publication checks, including original binary pages and actual binary-create acknowledgements. Public JSON projections preserve retained number words; the complete originals remain privately retained with their original version strings. Twelve original byte containers total 10,631,700 bytes and have fresh complete SHA, size, version, mode and single-link confirmation. The root does not claim an additional full-body transfer of those containers or independent decompression of the XZ files.

This closes the isolated LCM native qualification and original-record publication steps. The runner used for the campaign remains an isolated candidate; integration into the shared runtime and the existing whole-system acceptance gates are still pending. All 659 source-family, 422 syscall and 17 gate states remain unchanged.

## Linux reciprocal_scale: completed source increment

The [new scalar HIA component](native-linux-reciprocal-scale-v1.md) implements the pinned Linux reciprocal_scale operation with low-32 normalization of both raw carriers and an exact high-32 product result. The [actual SOURCE20 campaign](../validation/native-linux-reciprocal-scale-v1-20261223/source-r1/README.md) passed all 20 original controls with zero failures or errors, preserving the complete 26-file tuple. It adds 13 source, ABI, model, fixture and documentation files while retaining 13 existing inputs.

Root independently re-read all 21 original evidence files (236,769 B / 22 pages), the 64 full-width literal observations, all 25 distinguishing numeric mutations and all 32 parser refusals. The original interpreter counters remain 18,261 calls and 18,255 returns; the six admitted refusals are four fuel checks and two intentionally invalid shifts. Three large source streams totaling 16,206,430 B retain full hashes and versions; their complete bodies and archive remain pending. The [root review](../validation/native-linux-reciprocal-scale-v1-20261223/source-r1/root-final-review.json) and [row map](../validation/native-linux-reciprocal-scale-v1-20261223/source-r1/root-row-map.json) bind the exact source and publication result.

This is a source-qualified component. Native object compilation, ordinary native behavior and runtime integration are subsequent stages. Every whole-system gate, syscall and source-family status remains unchanged.

## GCD ordinary native qualification and complete original HOST archive

The GCD component has completed ordinary native PREP, BUILD, HOST and SAVED replay. The actual run completed **14,880 native calls** across the two scalar width profiles, followed by **14,880 saved-observation checks** with zero new calls. The complete BUILD evidence covers 28 original files, 5,736 bytes of machine text and 672 bytes of ABI metadata. Both complete HOST streams, 5,127,439 original bytes and 44,640 records, are retained as 136,396 bytes of lossless XZ.

The [root review](../validation/native-linux-gcd-v1-20261223/ordinary-native-r2/root-final-review.json), [row map](../validation/native-linux-gcd-v1-20261223/ordinary-native-r2/root-row-map.json) and [archive manifest](../validation/native-linux-gcd-v1-20261223/ordinary-native-r2/host-raw-xz-r1/manifest.json) bind the exact results. All 233 distinct operational originals remain privately retained, with labelled public projections and exact numeric-token preservation. The genuine first preparation failure remains separate. A later tool-runtime reset lost five final metadata create-response envelopes; the known complete blobs were recovered by read-only GET, and the limitation is explicit. No producer was restarted.

This increment publishes the completed standalone GCD evidence. The private historical runner is not installed into the current shared runtime. All source-family, syscall and whole-system gate statuses remain unchanged; the full Linux target remains open.

## Foundation image publication: actual 12-control pass

The [four-file build-publication fix](../validation/foundation-image-publication-r1/README.md) stages each foundation image in a unique file beside its destination, requires successful nonempty output and then renames it. Existing targets remain intact for failures before successful publication. Linker flags, thirteen object inputs and conversion flags remain unchanged; both targets depend on Makefile.

The actual ordinary campaign passed all 12 methods, with 64 make invocations and 58 controlled tool invocations. It covers 24 pre-commit refusals, four reproductions of the old partial-output defect and six incremental no-op observations. Root read and bound 20 original evidence files (927,103 B / 32 pages), including complete process records, and checked all 64 observations. Six explicit public envelopes preserve safe original report text; operational originals remain in verified owner-only project files. The test uses controlled image writers and executes no real compiler, linker, payload or guest. Hosted CI completion remains unclaimed. All source-family, syscall and whole-system gate statuses are unchanged.

## Integer-square-root ordinary native and complete HOST archive

The [four-stage root review](../validation/native-linux-int-sqrt-v1-20261223/ordinary-native-r1/root-final-review.json) records actual PREP, BUILD, HOST and SAVED success for the frozen private two-export scalar tuple. Root checked all 28 BUILD artifacts and four ELF objects, complete text/ABI metadata/358 decoder rows, and 15,362 native calls. SAVED checked 15,362 observations and 30,724 journal events without additional execution. Both original HOST streams are now fully published as lossless XZ: 6,279,055 raw bytes in 128,632 compressed bytes; see the [archive manifest](../validation/native-linux-int-sqrt-v1-20261223/ordinary-native-r1/host-raw-xz-r1/manifest.json).

The [publication map](../validation/native-linux-int-sqrt-v1-20261223/ordinary-native-r1/root-row-map.json) separates explicit public projections from safe original artifacts and identifies exact private original retention. The missing full original BUILD-start response remains recorded; the recovered binding is labelled. The historical private observer is not installed into the current shared helper. No source-family, syscall or whole-system gate is promoted, and full-system completion remains pending.

## LCM native adapter: 16 actual source controls and twelve tested paths

The exact corrected adapter job `1a2a7ba83c6-d253-1b388` passed all 16 methods in 2.323 seconds. Its 54 input identities, four loaded project modules and 54 functional read paths match the actual PREP. This commit publishes twelve tested adapter, fixture and guide paths while retaining all 42 original SOURCE20 inputs.

All 29,760 pair records remain ordered and intact, including 332 repeats. The four scalar entries retain two unsigned argument words and full unsigned results. Actual controls cover 128 fixed literals, 97 refusals and 1,244 domain observations, including 44 full-word boundary witnesses and 1,024 independent small-pair properties. The private proposal preserves the current strict observer, GuardedRoot and all 37 other native functions. The live shared runner is unchanged.

[Root review](../validation/native-linux-lcm-v1-20261223/native-adapter-source-r1/root-final-review.json), [publication map](../validation/native-linux-lcm-v1-20261223/native-adapter-source-r1/root-row-map.json) and [scope notes](../validation/native-linux-lcm-v1-20261223/native-adapter-source-r1/README.md) bind the result. The root verified 18 original files, 446,171 bytes, 23 immutable pages and all 13 process durables. Public report and refusal copies are explicitly marked privacy projections; complete original identities are retained. The original observations and domain streams total 5,573,168 bytes and remain pending full transfer.

SOURCE20, typed VM, compiler, decoder, admission gate, subject library, native subject and guest execution counters are zero for this adapter run. Ordinary native qualification remains a separate next step. All family, syscall, whole-gate and whole-Linux completion flags are unchanged.

## GCD ordinary adapter: actual SOURCE16 and full input preservation

The exact private adapter run `1a2a77ccd8c-d253-1a9db` passed all 16 methods in 1.651 seconds. All 47 input bytes and modes, four loaded project modules and 47 functional read paths match the actual PREP. The original 35 SOURCE20 files remain unchanged; twelve new adapter, fixture and guide paths are published.

The full 14,880 pair corpus retains 7,216 gcd32 cases, 7,664 gcd64 cases and 166 duplicate vectors. Source controls passed 112 fixed literals, 83 refusals and 600 domain observations, including complete unsigned 64-bit results and two scalar arguments. The private fixture preserves the current shared25 strict observer and GuardedRoot; the live shared runner is unchanged. SOURCE20, typed VM, compiler, decoder, gate, library load, native call and guest counters are zero for this qualification.

[Root review](../validation/native-linux-gcd-v1-20261223/native-adapter-source-r1/root-final-review.json), [exact row map](../validation/native-linux-gcd-v1-20261223/native-adapter-source-r1/root-row-map.json), [actual report](../validation/native-linux-gcd-v1-20261223/native-adapter-source-r1/report.json) and [complete original process records](../validation/native-linux-gcd-v1-20261223/native-adapter-source-r1/process-records.json) retain all 19 files and 24 version-bound pages, including 13 durables and the explicit empty stdin. The three small original JSONL streams are archived. The 2,257,239-byte synthetic observations stream remains explicitly pending full transfer; no computed hash is represented as an archived blob.

No family, syscall, broad gate, inventory-complete or full-rewrite status is promoted. Ordinary native qualification and later shared integration remain separate work.

## LCM original SOURCE20 raw streams: complete lossless preservation

All six original LCM SOURCE20 R2 streams are now preserved:71,739,698 bytes and96,567 lines. The three larger streams account for71,456,137 original bytes/96,344 lines; the original archive job compressed them to2,159,848 bytes and verified every byte by full decompression, SHA256, length and newline count. Their34 complete fixed-version binary pages and three actual whole XZ Git objects are retained. The three smaller JSONL files remain the previously published original byte strings.

The archive job `1a2a76870e2-d253-1a729` completed with exit0 and full292/0 streams. All13 original process files and the archive report were preserved; independent root checks matched every binary page, complete compressed hash, original before/after metadata, and actual Git create receipt. No source, interpreter, compiler, native or guest producer was rerun. The original source qualification at `a710b1afd6d3361e015af6f2143d34ec17dfadc1` and failed R1 records remain unchanged.

Evidence: [`root-final-review.json`](../validation/native-linux-lcm-v1-20261223/source-r2/raw-xz-archive-r1/root-final-review.json), [`manifest.json`](../validation/native-linux-lcm-v1-20261223/source-r2/raw-xz-archive-r1/manifest.json), [`root-row-map.json`](../validation/native-linux-lcm-v1-20261223/source-r2/raw-xz-archive-r1/root-row-map.json). Global family, syscall and gate statuses remain unchanged.

## LCM SOURCE20 R2: four scalar exports, actual source qualification

The LCM R2 source job `1a2a75202a2-d253-1a3ea` passed all20 original controls in81.744s with42 unchanged inputs and5 loaded project modules. The published HIA exports implement lcm and lcm_not_zero for low32 and full64 numerical profiles, with division before wrapping multiplication and the fixed Linux zero fallback. The32-bit profile uses raw-u64 carriers; this checkpoint covers source semantics.

Actual interpreter counts:32,164 admitted calls,32,157 returns,39,663,609 steps,9,214,107 blocks,2,989,407 checked shifts and96 parses. Four fuel and three checked-shift refusals account for the seven admitted calls without returns. Full original process streams and12 existing durable files were verified; the source request omitted stdin. The three smaller original JSONL streams are preserved in full. The remaining71,456,137B of three original streams have exact source metadata and await completion of the separately started lossless archive.

R1 PREP remains failed with exit1 and original0/912 streams; its full records are retained. R2 changes only the reviewed preparation handling for two exact empty HIA insertion spans; all42 leaf input bytes are unchanged. No native, shared-runner, guest, syscall-family or whole-kernel completion is claimed. All existing659 family,422 syscall and17 gate statuses remain unchanged.

Evidence: [`root-final-review.json`](../validation/native-linux-lcm-v1-20261223/source-r2/root-final-review.json), [`root-row-map.json`](../validation/native-linux-lcm-v1-20261223/source-r2/root-row-map.json), [`README.md`](../validation/native-linux-lcm-v1-20261223/source-r2/README.md).

## GCD source evidence: all six original streams preserved

The [original-stream archive](../validation/native-linux-gcd-v1-20261223/source-raw-xz-r1/README.md) closes the three pending GCD SOURCE20 transfers: 16,161,147 original bytes and 49,288 lines, stored as three complete XZ archives totaling 697,896 bytes. The archive process verified complete decompression hashes, sizes, newline counts and unchanged original versions. All 12 binary read pages, three actual Git objects and all 13 process durables are preserved. Combined with the earlier three small JSONL files, all six original source streams are covered (16,433,488 bytes; 49,472 lines). The original source producer was not rerun and no family, syscall or whole-system status changed.

## Integer square-root adapter: 16 source controls qualified

The [R2 adapter source qualification](../validation/native-linux-int-sqrt-v1-20261223/native-adapter-source-r2/README.md) records all 16 controls passing against 47 unchanged inputs and four actual project modules. The data path preserves 15,362 scalar observations, 96 literal results, 70 refusal observations, 568 domain observations and 820 repeated vector rows. The root verified all 19 original files, all 13 process durables and the three small JSONL streams; the 2,492,413-byte primary observation stream remains pending full transfer.

The [complete review](../validation/native-linux-int-sqrt-v1-20261223/native-adapter-source-r2/root-final-review.json) retains the original R1 failure and its unchanged inputs. R2 corrects one literal-table lookup and adds exact literal AST admission in preparation; all 16 method bodies are preserved. The private runner is fixture data. Its future 15,362 native calls remain an unexecuted plan, while the original source20 suite and typed interpreter are not rerun by this adapter stage. All whole-system, source-family and syscall statuses remain unchanged.

## Linux GCD: HIA source checks qualified

The [GCD source increment](../validation/native-linux-gcd-v1-20261223/source-r1/README.md) adds the two supplied-value low32 and full64 HIA profiles and preserves the frozen Linux binary-GCD body and explicit zero behavior. All 35 inputs retain the tested bytes and modes. The actual source suite passed all 20 tests, covering 14,880 corpus observations, 112 literal results, 34 mutant witnesses, 38 parser refusals and 1,468 properties. Its 16,470 admitted calls and 16,464 returns reconcile exactly with four deliberate fuel refusals and two checked-shift refusals.

The [root review](../validation/native-linux-gcd-v1-20261223/source-r1/root-final-review.json) binds the complete original process and 19 version-bound files. All 12 existing process durables and three small JSONL streams are preserved; the exact request omitted stdin. Corpus, call-events and properties total 16,161,147 original bytes and remain pending full transfer. The numeric low32 profile has no machine ILP32 qualification. Compiler, decoder, gate, native and guest counts remain zero for this source increment; every family, syscall and whole-system gate status is unchanged.

## kstrtobool original HOST raw archive closure

The complete original HOST journal and observations are now preserved in [host-raw-xz-r1](../validation/native-linux-kstrtobool-v1-20261223/host-raw-xz-r1/README.md): **585,613,752 raw bytes and1,585,248 lines** reconstruct from **2,933,900 XZ bytes across7 actual binary parts**. The original archive job compared full decompression SHA256/bytes/newlines, while root checked45 version-bound binary pages and13 complete durable files totaling49,592 bytes. [Root review](../validation/native-linux-kstrtobool-v1-20261223/host-raw-xz-r1/root-final-review.json) binds the original528,416 HOST calls and528,416 saved rechecks; this archive operation added no calls or tests.

A tool-runtime reset affected only collection state. Existing files were recollected with fresh actual receipts; the original producer and native campaign were not rerun. Whole-archive Git identities are marked computed; every published part has an actual create receipt. All659 family,422 syscall and17 gate statuses remain unchanged.

## Boolean string conversion: actual ordinary native closure

The frozen `kstrtobool` native campaign passes all four stages. It records 528,416 actual returned calls over 66,052 cases and eight offsets, followed by 528,416 saved rechecks. The complete text binding is 4,008 bytes and 74,093,008 input/output/guard bytes were compared. All 52 durable process files and 28 BUILD artifacts are retained. The HOST raw streams total 585,613,752 bytes and remain transfer-pending. See [the original four-stage evidence](../validation/native-linux-kstrtobool-v1-20261223/ordinary-native-r1/README.md) and [root's full review](../validation/native-linux-kstrtobool-v1-20261223/ordinary-native-r1/root-final-review.json). This is a leaf increment; all existing source-family, syscall and system-gate statuses remain unchanged.

## Shared signed64 and two-export32 integration: 25 components, SOURCE256 passed

The shared ordinary native registry, launcher source lists, Make targets and CI matrix now include `kstrtoll` and `kstrto32`, bringing the configured component count from23 to25. The current shared observer also enforces exact JSON argument/result/container types. **The fresh source/data campaign passed256 controls:232 retained and24 new.** All461 declared source identities matched before and after, all461 saved input snapshots and actual read paths matched, and55 loaded project modules matched their declared files. The five live-file changes have complete41-edit forward/reverse evidence; the entire461-file tested tuple is verified in the final tree.

The [actual R2 records](../validation/native-linux-kstr-conversions-shared25-20261223/source-r2/README.md) retain full outer/inner reports, original streams and13 durable process files. The original cancelled R1 remains unchanged with exit-9, unknown cause and its original RUNNING outer report; it receives no completed outer qualification. The revised auditor uses bounded streaming identity/count checks under the unchanged1GiB/1,200-second limits, with18 exact helper fixtures and the full execution barrier preserved.

The new signed64/two-export32 observations and9,952 JSON refusals are synthetic source/data checks. Existing private native results remain separate, and this shared run started no compiler, decoder, gate, native subject call or guest. The25-component workflow configuration is not a CI-green result. **Full transfer of17 raw streams,1,465,946,880 bytes, remains pending** with original host files, producer hashes and fresh metadata retained. Source-family, syscall and whole-system acceptance states remain unchanged.

## Bool SOURCE17 original byte archive: four streams complete

The complete four original streams from SOURCE17 job `1a2a6ac0f3a-d253-18d2e` are retained: **480,540,709 bytes and 530,491 lines**. The saved archive consists of **3,889,396 XZ bytes in 11 ordered Git blobs**, read through 66 original version-bound binary pages. The original archive job `1a2a6cb432f-d253-1912b` fully decompressed each file and compared the complete original hash, byte count and newline count; its 13 original process files bind the exact request, launch, successful exit and complete output.

The largest compressed stream is stored as eight ordered parts; the other three are complete XZ blobs. The [manifest](../validation/native-linux-kstrtobool-native-adapter-20261223/source-r3/raw-xz-r1/manifest.json) records reconstruction order and full identities, and the [root review](../validation/native-linux-kstrtobool-native-adapter-20261223/source-r3/raw-xz-r1/root-final-review.json) records independent checks. The prior candidate and transfer-pending records remain historical snapshots. This closes raw transfer for this SOURCE17 cohort without changing the original 17 checks, 33 input identities, source code or native qualification.

## Hweight native raw archive completed

The two original HOST streams are now fully preserved: 31,770,634 raw bytes and 239,100 lines, represented by 461,720 XZ bytes in two actual binary parts. The original archive job read every source byte, verified full decompression equality and preserved source modes and versions. Root independently reconstructed all eight original binary pages, checked both actual Git create responses and verified all 13 durable process files. No source or native producer was rerun.

[Complete original-byte review](../validation/native-linux-hweight-v1-20261223/native-desktop-r1/raw-xz-r1/root-final-review.json) · [Exact ordered parts and identities](../validation/native-linux-hweight-v1-20261223/native-desktop-r1/raw-xz-r1/manifest.json).

This closes the raw-content transfer pending in the preceding Hweight native checkpoint. The original 79,700 HOST calls and 79,700 saved rechecks remain unchanged. Whole-family, syscall and system-gate states remain unchanged.

## HIA integer square root: completed SOURCE20 campaign

Two new HIA integer-square-root exports now have a completed source campaign over 34 exact inputs: 20 new repository files and 14 retained files. The 32-bit numeric profile uses the low 32 bits of its u64 carrier; the 64-bit numeric profile uses the complete value. This is not a native 32-bit ABI qualification.

The 20 tests passed with 15,362 corpus cases, 96 literal facts, 24 numerical mutants and 38 parser refusals. The independent binary-search oracle checks the floor inequalities; the fixed shift/subtract invariant gives instruction bounds of 217 and 425. Original counters are 18,803 VM calls, 18,797 returns and six deliberate raises. All six original stream identities are retained; their 16,319,611 bytes remain pending full content transfer.

[Exact source and original process review](../validation/native-linux-int-sqrt-v1-20261223/source-r1/root-final-review.json) · [Result and remaining native work](../validation/native-linux-int-sqrt-v1-20261223/source-r1/README.md) · [Original SOURCE20 report](../validation/native-linux-int-sqrt-v1-20261223/source-r1/source-report-original.json).

Native adapter, compilation and real machine calls remain pending. Whole-family, syscall and full-system gate states are unchanged.

## Hweight R3: ordinary compiled host and saved qualification

The [four-stage native result](../validation/native-linux-hweight-v1-20261223/native-desktop-r1/README.md) completed on its frozen private R3 runner: PREP measured 106 source inputs, 52 Python files and nine qualified tools; BUILD produced matching subject objects with four scalar exports; HOST performed 79,700 calls; SAVED rechecked the same 79,700 observations with no new compiler, decoder, library load or subject call.

The complete 2,621-byte text, 1,312-byte ABI metadata, four symbol addresses and stack requirements (7,120 / 7,360 / 7,504 / 7,648 bytes) are bound by original artifacts and retained root byte-level ELF checks. The fixed 65,536-byte stack bound is unchanged. All 52 durable process files (588,491 bytes in 57 original pages) and 28 complete produced BUILD artifacts (729,244 bytes) are retained. Binary member Git identities are computed; the original bytes reside in the full base64 artifact capsule.

The two original host JSONL bodies total 31,770,634 bytes and remain [pending full transfer](../validation/native-linux-hweight-v1-20261223/native-desktop-r1/raw-streams-pending.json). The complete 106-source/Q9 identities are recorded, while their full source/tool binary archives are not duplicated here. The current public shared runner and all kernel default-runtime, guest, syscall, family and whole-gate obligations remain unchanged. This is an ordinary private-library qualification; full Linux acceptance remains HOLD.

## Shared SOURCE232: all fourteen original streams archived

The [complete original-data archive](../validation/native-linux-kstrtoull-shared-integration-20261223/source-r1/raw-xz-r1/README.md) now preserves every SOURCE232 JSONL body: 1,164,899,434 bytes and 1,765,681 lines, stored as 21,293,140 lossless XZ bytes in 52 binary parts. All 353 original read pages, fourteen completion records, complete original archive process records and full decompression comparisons are retained. Root independently reconstructed every compressed byte and verified all complete part and archive identities against the original producer report.

No SOURCE232 raw-content file remains pending. This closes data retention for that existing 232-control result; it adds no source tests, VM runs, native calls or Linux acceptance. The original 387 source identities and all whole-gate, syscall and source-family statuses remain unchanged. The separate launcher14 and Boolean SOURCE17 raw cohorts retain their own pending statuses.

A collector reset lost the last nine historical nested Git-create response bodies and interrupted an older completion create with an UNKNOWN outcome. Those gaps remain explicit. A separate immutable candidate tree confirms all nine existing blobs' types, modes, identities and sizes; all original pages and exact bytes are retained. No unknown create was blindly repeated, no binary UTF-8 readback is claimed, and the producer was not rerun.

## Boolean prefix native adapter: R3 SOURCE17 completed

The [R3 source result](../validation/native-linux-kstrtobool-native-adapter-20261223/source-r3/README.md) records 17 passing controls, all 33 frozen physical inputs, 32 functional read paths and four loaded modules. Its complete original report, 13 durable process records, before/after identities, issued requests and inner logs are retained. The root independently checked all 17 method outcomes and every measured source identity before publication.

This increments the adapter and its exact-type, full-root pure JSON checks. The existing Boolean SOURCE16 and HIA VM were not rerun; no compiler, decoder, gate, subject load/call or guest ran. The 16 source changes include 14 additions and two same-value Linux-commit metadata aliases. Seventeen historical source files remain unchanged. Shared production registration and every whole-system gate, syscall and source-family status remain unchanged.

All four original JSONL streams are identified in [raw-pending.json](../validation/native-linux-kstrtobool-native-adapter-20261223/source-r3/raw-pending.json): 528,416 matrix, 440 literal, 32 refusal and 1,603 private JSON records, totaling 480,540,709 bytes. Their full metadata matches the original source report; full body transfer is pending. Ordinary native build/run/saved verification requires its own execution evidence.

## Hweight R3 original domain stream: standalone transfer recovered

All 624 original domain/property observations (76,168 bytes) are now retained as a standalone [domain.jsonl](../validation/native-linux-hweight-v1-native-adapter-20261223/source-r3/domain.jsonl), with Git identity `dc75d0e61812cbfe2e038fbeaa14f027dc02220a`. Following the initial UNKNOWN/404 recorded in the earlier R3 checkpoint, one identical-byte recovery create and complete readback succeeded. The [receipt](../validation/native-linux-hweight-v1-native-adapter-20261223/source-r3/domain-recovery-r1/recovery-receipt.json) preserves the original failure and recovery responses. No source test, model, compiler or native call was rerun. The separate 12,399,698-byte large observation stream remains pending archival transfer; full Linux completion is unchanged.

## Hweight ordinary adapter R3: actual source qualification

The R3 pure source suite passed all 16 methods on 44 measured and unchanged physical/functional inputs, loading four project modules. This increment publishes 12 new live adapter and fixture paths while retaining all 32 original HIA source paths. The private observer now requires an exact list for roots; the original 624 domain/property rows include all 16 new empty-dictionary/empty-string refusal observations. The complete corpus has 79,700 synthetic observations, with 96 literals and 84 refusals. No compiler, decoder, gate, native subject load/call or guest ran in these source stages.

Both original jobs and all 26 durable command records are retained. Root verified the complete report pages and all three small original JSONL streams without rewriting u64 integers. The domain stream is complete inside the corrected original-page capsule; its standalone Git create returned UNKNOWN and expected-object GET returned 404, and no repeat create was issued. The 12,399,698-byte large observation stream remains pending full archival transfer. R2 history and the single-field derived-state correction remain preserved.

The private runner fixture remains distinct from current shared native code. Actual native closure, build/load/call qualification, whole-system gates and full Linux completion remain open. See [the original results](../validation/native-linux-hweight-v1-native-adapter-20261223/source-r3/README.md) and [root review](../validation/native-linux-hweight-v1-native-adapter-20261223/source-r3/root-final-review.json).

## Ordinary kstrto32: actual native execution and strict saved-data verification

The frozen private two-export HIA component completed all five original stages with exit 0: preparation, build, ordinary host, saved verification and strict original JSON readback. The host returned 149,360 results across 18,670 original cases and eight offsets, including 74,640 unsigned and 74,720 signed results. It compared 26,826,904 complete allocation/guard bytes using one sealed library load.

Both complete ELF files are retained with their original version-bound pages and actual binary create receipts. The 25,240-byte text and672-byte ABI agree between object and library; required stacks23,104/24,640 remain below65,536. The later strict reader checks every original observation and all298,720 started/returned events with exact JSON types, roots, addresses and full hex. It fully reads272,904,988 original input bytes with unchanged identities and no new project evaluation or machine call.

Root verified528 checks and101 distinct complete original files, including65 durable process files and28 build artifacts. All106 source texts are retained:105 match current published paths, while executed private runtime4338f4711cdd644ddae0628c386d62eb378af813 is preserved as an explicit snapshot. The different current shared runtime5b3cfed0879095ee570e2cafd629322562af6d92 does not inherit this machine qualification. Shared registration remains separate. Full transfer of the two original host JSONL files,207,110,272 bytes, is pending despite their completed strict readback.

[Actual qualification](../validation/native-linux-kstrto32-v1-20261223/ordinary-native-r1/README.md), [root review](../validation/native-linux-kstrto32-v1-20261223/ordinary-native-r1/root-final-actual-review.json), and [full publication mapping](../validation/native-linux-kstrto32-v1-20261223/ordinary-native-r1/root-publication-row-map.json) retain the original requests, outputs and scope. Whole-system, syscall and source-family acceptance states remain unchanged.

## Hweight 适配器 R2 原始执行证据与新增容器缺口

- PREP 与 SOURCE16 均为原任务实际 exit 0；16 项测试通过，44 个源文件前后不变，4 个模块，79,700 条合成记录。
- 本次保留全部 26 份原进程文件、完整日志、96 条字面量、84 条拒绝记录和608条域检查原始 JSONL；12,399,698 字节大观察文件仍待全量归档。
- 原 R2 已覆盖布尔值和浮点数参数拒绝；后续静态复核发现 scalar `roots={}` 与 `roots=""` 仍会通过空迭代。原测试结果不覆盖这两例，另行 R3 修复和测试正在推进。
- 12 份 R2 新源仅保存为历史快照，本提交不登记为生产适配器；32 份原 HIA 输入保持。VM、机器码调用与 guest 均未新增，659 个目录族、422 个系统调用及17个整体验收门的状态不提升。
- 完整核验：validation/native-linux-hweight-v1-native-adapter-20261223/source-r2/root-final-actual-review.json；原始材料：validation/native-linux-hweight-v1-native-adapter-20261223/source-r2/final-packet.json。

## Shared kstrtoull launcher: original14 source controls passed

The separate launcher has now passed all 14 original source/typed-interpreter methods in 21.817 seconds. This supersedes the earlier checkpoint's pending launcher status; the original SOURCE232 and candidate-time records retain their historical wording. Exactly 28 source paths were read, and all original, staged and driver bytes and modes remained unchanged. The five defining Python files and four persistent project modules are recorded separately.

The actual 6,351 corpus observations retain all original lists and VM counters: 9,536 calls and 9,534 returns. The two-call difference is retained without normalization. Root independently checked 145 actual assertions, 13 complete original durable files and 6 complete small output files. The two larger new outputs total 42,787,147 bytes and still need full raw-content transfer; this is separate from the 14 SOURCE232 JSONL files. No compiler, decoder, gate, native subject or guest ran in this launcher campaign.

[Actual report](../validation/native-linux-kstrtoull-shared-integration-20261223/launcher-source14-r1/report.json), [root review](../validation/native-linux-kstrtoull-shared-integration-20261223/launcher-source14-r1/root-review.json) and [complete evidence row map](../validation/native-linux-kstrtoull-shared-integration-20261223/launcher-source14-r1/rowmap.json) preserve the original command and result. The ordinary observer strict-type correction remains a separate work item. All 659 source-family obligations, 422 syscall rows and 17 whole-system gates retain their recorded status.

## Shared unsigned conversion registration: 232 source controls

The bounded HIA `kstrtoull` leaf is registered as shared ordinary component 23. The original campaign passed all 232 controls in 244.587 seconds with 387 unchanged source inputs and 49 actual project modules. Its 50-path execution allowlist is separate from the observed module count. The prior 214 controls remain as 210 whole bodies and four complete-parent restorations; 18 controls inspect the current integration.

Five shared files, the frozen candidate guide and seven fixtures are published with complete inverses. The 50,808 new rows are synthetic; this stage adds no native calls. The separate launcher14 remains unexecuted. Both original jobs retain all 13 durable files, including SOURCE's empty stdin. Fourteen new JSONL files totaling 1,164,899,434 bytes remain at their recorded source locations and need full transfer.

The earlier unsigned host's 72,492,888 raw bytes were already archived in commit `841c9ab7a723f748d37165d139740b8c57b6b5eb`; its original SAVED MCP start gap and auxiliary artifact transfer remain distinct. The candidate guide keeps its creation-time bytes, while [this actual summary](../validation/native-linux-kstrtoull-shared-integration-20261223/source-r1/summary.json) records current results. [Root review](../validation/native-linux-kstrtoull-shared-integration-20261223/source-r1/root-review.json) and [row map](../validation/native-linux-kstrtoull-shared-integration-20261223/source-r1/rowmap.json) bind the original records.

A separate review identified permissive scalar-argument record equality (`False == 0` and `0.0 == 0`) in the inherited observer. Strict type validation and rejection witnesses are being developed separately; this result does not close that reader issue. The full Linux inventory, 659 family obligations, 422 syscall rows and 17 whole-system gates retain their prior status.

## HIA software bit count: four exports, 16 source controls passed

The HIA implementation now includes software bit counts for widths 8, 16, 32 and 64, bound to 14 Linux source files and 23 author pins. The original source suite passed all 16 methods over 79,700 corpus inputs, including the complete 8-bit and 16-bit domains, 96 fixed facts, 24 scoped semantic mutants, 18 parser refusals and 2,107 property observations. All 32 declared input files retained their full bytes and modes; five project modules were measured.

The interpreter recorded 44 parses, 81,906 calls and 81,901 returns. Four deliberate fuel refusals and one checked-shift refusal explain the difference; the raw counters are retained. Root independently recomputed all 96 actual fixed facts with exact BigInt arithmetic and verified all 24 scoped mutated source identities. The source contains four functions, four blocks and 100 instructions, with checked-shift effect 8 and an expected four-record metadata size of 1,312 bytes.

PREP retains 13 original durable files; SOURCE retains its actual 12 because stdin was omitted. Four small original JSONL streams totaling 441,632 bytes are committed unchanged. Full transfer of the 17,358,635-byte corpus remains open. This slice has source interpretation evidence; ordinary native BUILD/HOST/SAVED is the next separate stage. Source-family, syscall and whole-system statuses are unchanged.

Evidence: [source qualification](../validation/native-linux-hweight-v1-20261223/source-r1/qualification.json), [root review](../validation/native-linux-hweight-v1-20261223/source-r1/root-final-review.json), [publication row map](../validation/native-linux-hweight-v1-20261223/source-r1/rowmap.json).

## kstrto32 adapter: original 22 controls passed

The two-entry 32-bit conversion adapter now has an actual SOURCE result: 149,360 eight-offset synthetic observations, 880 literal facts, 58 refusal observations and 568 domain observations. The 45-file input tree includes all 32 unchanged core files and 13 new source, test and documentation paths; 44 functional reads and four project modules were measured. Both PREP and SOURCE retain their original 13 durable records, exact issued/start responses and complete streams.

The adapter controls do not run the typed HIA interpreter or native subject. The private four-addition runner proposal is reviewed data; shared native, Make and workflow sources are unchanged. Full transfer of the two large raw streams totaling 173,370,344 original bytes remains open; the two smaller streams totaling 789,782 bytes are preserved in full. The next execution stage is a separately qualified ordinary native BUILD/HOST/SAVED campaign for both 32-bit entries.

Evidence: [original source result](../validation/native-linux-kstrto32-v1-20261223/adapter-source-r1/report.json), [root review](../validation/native-linux-kstrto32-v1-20261223/adapter-source-r1/root-final-review.json), [complete row map](../validation/native-linux-kstrto32-v1-20261223/adapter-source-r1/rowmap.json).

## Original kstrto32 source observations: all five streams retained

The SOURCE22 result at `066862365f9f613641eb7b148e5e930db6260ee6` is unchanged. The three remaining large original streams now have complete lossless archives: **100,422,020 original bytes → 615,784 XZ bytes**. Full decompression matched original lengths, SHA256 and newline counts. All 11 fixed-version transfer pages, three actual binary Git creates and full read-back text capsules are retained, with unchanged source modes and versions. The archive job has all 13 durable files and complete 297-byte stdout/empty stderr.

Together with the existing 260,288-byte mutants stream and 3,653-byte parser-refusals stream, all five original SOURCE22 observation files totaling **100,685,961 bytes** are now preserved. See [manifest](../validation/native-linux-kstrto32-v1-20261223/source-r2/raw-xz-r1/manifest.json), [root review](../validation/native-linux-kstrto32-v1-20261223/source-r2/raw-xz-r1/root-final-review.json) and [publication rows](../validation/native-linux-kstrto32-v1-20261223/source-r2/raw-xz-r1/rowmap.json). This archive performs no new source suite, HIA interpretation, compiler, machine call or guest execution; all whole-system obligations remain open as recorded.

## Original kstrtoull host streams: complete lossless archive

The original 50,808-call host campaign and saved verification at `c40c11ca672d0b6853b082c690f76a97380c3a96` are unchanged. Its two pending host JSONL streams are now preserved in full: **72,492,888 original bytes → 841,656 XZ bytes**. The reviewed archive job checked the complete decompression against the original hashes, lengths and newlines. All 14 immutable-version transfer pages reconstruct both actual binary Git objects from full read-back text capsules. The original sources retained their mode, version and SHA256. The archive's 13 durable files and complete 311-byte stdout/empty stderr are retained.

See [manifest](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/raw-xz-r1/manifest.json), [root review](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/raw-xz-r1/root-final-review.json) and [publication rows](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/raw-xz-r1/rowmap.json). The earlier saved-verification MCP start-response gap remains documented. Auxiliary build/gate/decoder transfer is pending; no source suite or native call was rerun. All source-family, syscall, whole-system, shared/default-runtime and guest acceptance states remain unchanged.

## Original kstrtoll host streams: complete lossless archive

The ordinary qualification at `720b88c9f486183ae1291aada64db38d86a191cb` retained 102,112 host returns and 102,112 saved verifications. Its two pending original host JSONL streams are now fully preserved: **139,792,568 original bytes → 1,514,896 XZ bytes**. The reviewed archive job fully decompressed both streams and required their original SHA256, lengths, newline counts and final-newline state. All 25 fixed-version transfer pages and the actual binary-create responses are retained; read-back text page capsules reconstruct every compressed byte. Source mode and version stayed unchanged. All 13 original job durable files and complete 312-byte stdout/empty stderr are included.

See [archive manifest](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/raw-xz-r1/manifest.json), [root review](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/raw-xz-r1/root-final-review.json) and [exact publication rows](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/raw-xz-r1/rowmap.json). The connector's binary GET limitation remains explicit; complete recovery is available through the retained text page capsules. Auxiliary compiler/gate/decoder transfer is still pending. The source/native suites were not rerun. The 659 source families, 422 syscall obligations, 17 whole-system gates, default-runtime integration and guest acceptance retain their previous status.

## Ordinary kstrtoll native qualification: 102,112 calls and saved returns

The [signed ordinary native campaign](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/README.md) completed two HIA subject compilations, the original ordinary admission gate, and **102,112 native returns** from 12,764 cases at eight offsets. One sealed library load compared **18,345,960 bytes** across complete captured input, signed output and guard regions. Saved verification rechecked every return with zero new compiler, decoder, library load or subject call.

The actual closure contains **104 source files, 52 parsed Python modules and nine qualified tools**. Both complete ELF files bind identical 14,395-byte text and a 352-byte ABI record; parameters `[6,1,7]`, five flat words, effects 14 and contract 1 remain fixed. The stack requirement is 25,024 bytes against the original 65,536-byte bound. All four original stage start responses and all thirteen durable files for each machine stage are retained with the [root review](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/root-final-review.json) and [publication map](../validation/native-linux-kstrtoll-v1-20261223/ordinary-native-r1/rowmap.json).

The original source19 and adapter19 qualifications remain separate. Raw host JSONL totals 139,792,568 bytes; its full archive and auxiliary machine artifacts remain pending. This qualification advances the supplied-value parser. Shared component integration and whole-system Linux acceptance remain separate work, with all 659 source-family obligations, 422 syscall rows and 17 gates retaining their recorded statuses.

## HIA kstrtouint and kstrtoint: 22 source controls passed

The new [dual-entry HIA source](../src/linux_kstrto32_v1.hepta) implements supplied-value unsigned and signed 32-bit parsing with two `[6,1,7]` exports and exactly four output bytes. Its seven functions retain the pinned Linux order for u64 overflow, tail validation, signed64 admission where applicable, and final uint32/int32 range checks. The source has 90 blocks, 378 instructions and 595 function-wide SSA definitions; nineteen complete Linux reference/type files are locked with the exact source identities.

The [actual source campaign](../validation/native-linux-kstrto32-v1-20261223/source-r2/README.md) passed all **22 controls in 54.605 seconds**, using 32 unchanged physical inputs and five project modules. It recorded 18,670 corpus rows, 880 literal observations, 62 semantic mutants, 16 parser refusals and 9,997 property rows. All 59 public-difference mutant witnesses were independently compared with exact u64 values; two further witnesses test private saturation and one triggers the checked-byte-load refusal. The original 29,606 VM calls and 29,603 returns retain those refusals. The two exports each have an explicit fuel-refusal test.

Original reports, all twelve actual durable job files, full inner streams and complete mutant/parser raw streams accompany the [root review](../validation/native-linux-kstrto32-v1-20261223/source-r2/root-final-review.json). No stdin was supplied, and no synthetic thirteenth durable was created. The remaining corpus/golden/property streams total 100,422,020 bytes and still require complete archival. The next component steps are the frozen dual-entry native adapter, ordinary compiled execution, and shared test integration. Whole-system gate, syscall and family statuses remain unchanged.

## Ordinary kstrtoull native qualification: 50,808 calls and saved returns

The [ordinary native campaign](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/README.md) completed two subject compilations and the original ordinary admission gate, then all 6,351 cases at eight offsets. The host returned **50,808 calls** from one sealed load and compared **9,592,784 bytes** across the complete captured input, output and guards. Saved verification rechecked every return with zero new compiler, decoder, load or subject call.

The measured closure is **103 source files, 52 parsed Python modules and nine qualified tool inputs**. Full object/library text is identical at 13,117 bytes; one 352-byte ABI record retains `[6,1,7]`, five words, effects 14 and contract 1. Stack demand is 23,680 bytes against the unchanged 65,536-byte bound. The source14 and adapter16 reports remain separate original qualifications. The [root review](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/root-final-review.json) and [exact publication map](../validation/native-linux-kstrtoull-v1-20261223/ordinary-native-r1/rowmap.json) preserve the original stage reports, durable requests, full streams and complete ELF bytes.

The 72,492,888 bytes of host JSONL and auxiliary machine artifacts still require complete archival. The SAVED start-response gap caused by the tool-runtime reset is recorded alongside all 13 surviving durable job files. Shared test-component integration remains the next source change. The 659 source-family obligations, 422 syscall rows and 17 whole-system gates retain their current statuses.

## Clock conversion shared integration: 214 source controls passed

The [clock HZ integration](../validation/native-linux-jiffies-clock-hz-v1-20261223/native-integration-source-r2/README.md) brings the shared ordinary
runner to **22 components**, adding the four jiffies/timespec64/clock conversion
exports to the runner, launcher, Make fragment and CI matrix. The complete
source campaign passed **214 controls in 210.613 seconds**, with zero failures
or errors. All 344 physical source inputs remained byte- and mode-identical;
344 source paths were read and 46 project modules loaded.

The first 214-control run failed eight current-identity assertions. The original
failure and all three original job records remain archived. The corrected run
updates 30 identity rows in eight current-pin dictionaries and their exact
restoration metadata. It preserves every method body and all R1 runtime,
launcher, Make and workflow bytes. The successful cohort is 167 complete
historical methods, four explicitly extended parent-restoration methods,
28 retained adapter methods and 15 current integration methods.

The clock synthetic observer produced 431,136 complete-root observations,
including 1,440 refusals and 33,804,624 root-span bytes. This source campaign
adds zero compiler, decoder, gate, native load/call or guest events; the earlier
ordinary native qualification remains separate. Thirteen raw JSONL streams,
1,101,824,258 bytes in total, remain pending archival with full original
identities retained. All 17 whole-system gates, 422 syscall rows, 659 family
obligations and whole-system completion flags remain unchanged.

## Earlier shared forward conversion: 199 source controls passed

The [21-component shared integration](../validation/native-linux-units-to-jiffies-hz-integration-20261223/source-r1/README.md) now wires
milliseconds/microseconds-to-jiffies into the ordinary runner and refreshes the
already-published function-wide SSA bindings for units64 and LP64 word conversions.
The five existing shared files and four frozen support additions passed their
unique source campaign: **199 controls, zero failures/errors**, 307 unchanged
physical inputs and 43 actual project modules. The full original stderr records
199 unique successful methods in 165.088 seconds.

The forward synthetic observer checked **419,784 calls**: 419,160 successes and
624 refusals, with 31,889,580 root-span bytes per before/after side. This campaign
adds zero native compiler, decoder, load, call or guest events. The original f6
CI failures remain linked alongside their complete original logs. Raw archival
is pending and is recorded separately from the source result.

This closes the source integration and stale-identity regression for the shared
runner. The full-system inventory, 23 mapped time sources and all 17 pending
gates retain their prior status.

## Concrete progress and next integration edges

The [time64 increment](../validation/linux-time64-native-20261223/README.md)
adds three HIA arithmetic exports to the five existing value exports. Their final
strict-replay campaigns execute 9,266 native calls and preserve full root/guard
observations. The source interpreter, independent integer models and native
execution are separately recorded. Arithmetic overflow is explicitly checked.
The [old-timeval increment](../validation/linux-timeval64-native-20261223/README.md)
adds a full signed64 nanosecond conversion and passes 4,116 actual HIA calls.
The separate [readonly-alias campaign](../validation/linux-time64-readonly-alias-native-20261223/README.md)
passes 1,728 calls using shared physical input allocations and exclusive outputs.
Each campaign retains its own exact candidate and execution-free saved replay.
The subsequent [calendar and time-predicate increment](../validation/linux-calendar64-and-predicates-native-20261223/README.md)
adds three HIA exports and passes 4,821 actual calls, with separate exact-C
reference checks and saved replay. These remain supplied-value components;
the clock hardware, timekeeping and syscall integration edges below stay open.
The [protected-page time-predicate successor](native-linux-time64-predicates-protected-native.md)
adds nine actual length-refusal calls with every input backing inaccessible,
an independent SIGSEGV control and execution-free saved replay. It closes this
bounded refusal-order check; general kernel usercopy and fault handling remain
open.

The [jiffies64 native successor](native-linux-jiffies64-native.md) executes all
7,488 named scalar cases through the existing five HIA exports and preserves
their exact full-width boolean returns. Independent original-C comparison and
zero-execution saved replay pass. Live counter acquisition, HZ conversion,
timekeeping ownership and timer delivery remain integration edges.

The subsequent ordinary ktime campaigns now retain actual HIA execution for
[nine scalar exports](../validation/native-linux-ktime-scalars-v1-20261223/ordinary-r1/README.md)
with 14,092 calls and
[three ordering exports](../validation/native-linux-ktime-order-v1-20261223/ordinary-r1/README.md)
with 8,475 calls. Each completed its own build, sealed subject load and
execution-free saved replay. The source closures were independently measured
as 94 and 91 files respectively; these counts are specific to those candidates.

Four further ordinary campaigns complete build, sealed host execution and
saved-data replay: [ktime_set](../validation/native-linux-ktime-set-v1-20261223/ordinary-r1/README.md)
with 9,498 calls; [ktime_add_safe](../validation/native-linux-ktime-add-safe-v1-20261223/ordinary-r1/README.md)
with 12,033 calls; [ktime_delta](../validation/native-linux-ktime-delta-v1-20261223/ordinary-r1/README.md)
with 3,314 calls (1,657 each for microseconds and milliseconds); and
[clocksource_delta](../validation/native-linux-clocksource-delta-v1-20261223/native-r1/README.md)
with 19,900 calls. Their independently measured source closures contain
98, 96, 101 and 95 files. The four campaigns total 44,745 actual returns and
44,745 saved rechecks; each saved phase performs zero new machine execution.
All original full-width observations, binaries, qualified tools and process
records are retained. These supplied-value helpers now have ordinary native
evidence; time acquisition and timekeeper integration remain open.

The [common source entry](../validation/linux-ktime-leaf-source-entry-20261223/source-r1/README.md)
now runs the original `ktime_order`, `ktime_set`, `ktime_add_safe`, `ktime_delta`
and `clocksource_delta` suites from pinned staged inputs. Its five actual runs
pass 82 tests and retain 53,220 named corpus vectors. These are source/model
campaigns, separate from the native call counts above. The independently
implemented [clocksource_cyc2ns leaf](../validation/linux-clocksource-cyc2ns-v1-20261223/source-r1/README.md)
passes 14 source tests and 4,964 vectors, including u32 multiplier/shift
normalization, wrapped u64 multiplication, all valid shifts and complete output
preservation on refusal. Its [shared integration source campaign](../validation/native-linux-clocksource-cyc2ns-integration-20261223/source-r2/README.md)
subsequently passes 92 controls, preserving the first failed revision and all
39,712 synthetic alignment observations. The exact remote workflow at
`39ee5aac` now passes the new component job with the other 14 jobs. The
[independent ordinary-host campaign](../validation/linux-clocksource-cyc2ns-native-20261223/ordinary-r1/README.md)
now completes 39,712 actual calls at eight byte alignments and 39,712 saved
rechecks. It compares 3,004,784 full root/guard bytes, binds the complete 1,831-byte
loaded text and retains its 96-file source closure and fixed-stack qualification.

The [elapsed composition](../validation/native-linux-clocksource-elapsed-v1-20261223/source-r1/README.md)
passes ten source tests and 25,059 supplied-value cases. Its native-support
source controls pass 23 tests. The subsequent [three-object build](../validation/native-linux-clocksource-elapsed-v1-20261223/native-build-r1/README.md)
qualifies the complete 4,932-byte linked text, two provider relocations and
12,496-byte stack requirement within the fixed 65,536-byte policy. The original
host launch remains UNKNOWN and its original request is fenced against future
launch. The [independent R2 campaign](../validation/native-linux-clocksource-elapsed-v1-20261223/native-host-r2/README.md)
now completes 50,118 public calls and 50,118 saved rechecks over 25,059 cases at
two offsets. It compares 9,267,250 full root/guard bytes and binds every loaded
text byte and export address. R2 retains a separate identity; it does not resolve
the first campaign's unknown history. Dynamic provider call counts remain
unmeasured. The [complete object capsule](../validation/native-linux-clocksource-elapsed-v1-20261223/objects-r1/README.md)
preserves all source/build inputs, original failed source controls and packaging
failures, with 983 archive members read back in full.

The [clock multiplier/shift source increment](../validation/native-linux-clock-mult-shift-v1-20261223/source-r1/README.md)
passes 24 source/model/actual-HIA-text controls, 2,178 corpus vectors,
160 literal observations and 81 complete divider traces. It preserves Linux's
shift-zero fallback with the final shift-one quotient. This source qualification
adds no native, clock-hardware or syscall execution.

The [multiplier/shift shared integration](../validation/native-linux-clock-mult-shift-integration-20261223/source-r1/README.md)
now passes 118 source controls against a 163-file candidate. It adds the fifteenth
time component, an independent adapter, full-root comparisons and eight byte
offsets to the shared native harness, source launcher, Make target and automatic
workflow matrix. The 17,424 mult_shift observations in this qualification are
synthetic; no native execution is attributed to this source campaign. All source
bytes/modes remain unchanged and the original 24 HIA controls were not rerun.
The complete source capsule retains 777 members and 80,352,384 payload bytes,
including original observations, parent inputs, peer reviews, full process
records and the first archival-reader failure. All member bytes and modes were
read back; no source test or model was rerun while packaging.

The [exact remote multiplier/shift native campaign](../validation/native-linux-clock-mult-shift-v1-20261222/remote-ci-fa60cc94/README.md)
now closes this component's ordinary object/host/saved acceptance at `fa60cc94`.
All 16 time64 workflow jobs pass. The new component has 97 fixed source inputs,
a 5,241-byte linked text, 352-byte ABI record and 15,136-byte stack requirement
within the unchanged 65,536-byte policy. Its 17,424 actual native calls and
17,424 saved rechecks bind all 34,848 journal records and 1,319,208 full root/guard
bytes. The unchanged original 384-file artifact is preserved in full. The same
commit's elapsed regression also passes 50,118 native calls and 50,118 saved
rechecks. These remote executions retain separate identities from earlier local
source/model campaigns; no duplicate local native campaign was launched.

The [clocksource limits source increment](../validation/native-linux-clocksource-limits-v1-20261223/source-r1/README.md)
adds maximum-adjustment, maximum-raw-delta and safe-nanosecond-range helpers.
All 26 source/model/actual-HIA-text controls pass over 4,910 corpus vectors,
83 literal observations, 81 complete divider traces and 233 property observations.
The checks reject 22 semantic mutants, 22 parser mutations and six source/pin/mode
changes, and retain seven independent wrong-algorithm witnesses. All 28 source
inputs remain byte- and mode-identical. Its subsequent ordinary native
qualification is recorded in the exact `4f0725a2` campaign below.

The [clockevent delta2ns source increment](../validation/native-linux-clockevent-delta2ns-v1-20261223/source-r2/README.md)
passes 19 source/model/actual-HIA-text controls over 7,278 corpus vectors,
144 literal observations, 578 property observations and 81 complete divider
traces. It rejects 20 semantic mutants and 20 parser mutations and retains
strict rounding-space equality, wrapped shift overflow, zero-multiplier
correction and the 1,000 ns minimum. The original unexecuted candidates retain
the incorrect 704-byte metadata prediction; R2 corrects it to the independently
checked 672-byte layout. All 24 source files remain byte- and mode-identical,
with zero native, compiler, guest or privileged execution. Machine-object and
clock-device integration remain open.

The [clockevent native adapter source increment](../validation/native-linux-clockevent-delta2ns-v1-20261223/native-adapter-source-r1/README.md)
now passes 16 new controls: 14 adapter/data checks and two ABI compatibility
checks. It preserves all 7,278 original cases and full 16-byte output fields,
with 29 fixed sources, 24 actual source reads and five loaded modules. The
minimal author/ABI linux_reference alias retains every original field and the
672-byte metadata expectation. Original source19 and typed-text suites were not
rerun. The proposed 58,224-call ordinary native campaign remains unexecuted.
The full adapter capsule now preserves 179 members and 6,838,688 payload
bytes, including the 29-file candidate, all 24 original source files and four
original process histories. Every member's complete bytes and modes were read
back. Archival performs no additional source, model or machine execution.

The [clockevent shared integration source campaign](../validation/native-linux-clockevent-delta2ns-integration-20261223/source-r2/README.md)
now passes 142 controls against 217 unchanged inputs, with all 217 paths read
and 31 project modules loaded. It retains the prior 130 controls and adds 12
checks of the current two-export integration. The 58,224 complete synthetic
observations cover 7,278 original cases, eight offsets and 4,862,216 allocation-
span bytes. These source-stage observations remain synthetic. The subsequent exact
native candidate is recorded below.
R1 retains its actual one-test failure. R2 changes one new assertion to compare
the two equal nine-pattern additions while preserving each complete, historically
different push/PR list and all 217 path-coverage checks. All production wiring,
arithmetic, source19/adapter16 qualifications and machine policies are unchanged
between R1 and R2. Both original campaigns and their full streams are retained.
The completed source capsule preserves all 1,696 members and 308,987,393
payload bytes, including both source campaigns, their complete synthetic
journals, all 17 original process histories and the separate failed first
archival attempt. Every member has full byte and mode readback. The original
failed report's null corpus counters are retained; only the archive reader's
expectation was corrected. Capture also retains the complete original pack
request and all 13 durable job files. This archival work adds no source,
model, compiler, native or guest execution.

The [exact clockevent native CI result](../validation/native-linux-clockevent-delta2ns-v1-20261223/remote-ci-f8b221d3/README.md)
passes all 18 time jobs and the elapsed workflow at `f8b221d3`. The new
clockevent component completes 58,224 actual calls and 58,224 saved rechecks,
with 96 exact build inputs, two identical 9,048-byte compiler outputs,
7,567 unchanged text bytes and a maximum 19,504-byte stack requirement.
Its 7,278 cases at eight physical offsets compare 4,862,216 complete root
and guard bytes. The complete original ZIP, seven raw reports and original
API/log records are retained; all 240 members and 209,266,133 payload bytes
have full readback. The separate original elapsed job completes 50,118 calls
and saved rechecks. No packaging or saved reader adds native execution.

The [supplied-HZ nanoseconds-to-jiffies source increment](../validation/native-linux-nsecs-to-jiffies-hz-v1-20261222/source-r1/README.md)
passes 21 source/model/typed-text controls over 14,828 corpus cases, all 12,276
admitted HZ profiles, 400 literal observations and 81 complete divider traces.
It retains original C branch priority, pre-division unsigned multiplication wrap,
low32 profile normalization and whole-output preservation on refusal. All 28
source files remain byte- and mode-identical. Machine and kernel integration
remain open.
The full source21 capsule preserves 327 members, 35,433,700 payload bytes and
325 original paths with complete byte/mode readback, including all original
22/25/28 source stages and four process histories. Original typed-text counts
remain 15,698 attempts and 15,695 returns; packaging adds no execution.

The [nanoseconds-to-jiffies native adapter source increment](../validation/native-linux-nsecs-to-jiffies-hz-v1-20261222/native-adapter-source-r1/README.md)
now passes 16 new data/ABI controls against 31 unchanged source inputs. It
preserves all 14,828 original cases, raw u64 words and whole-output refusal
behavior, with nine pin and 22 Python-carrier refusal records. The ABI and
source-lock discovery aliases retain every original field and the author's
672-byte metadata layout. The original source21 suite was not rerun. Its
118,624-call eight-offset native campaign was still planned at that adapter
checkpoint; the subsequent shared source integration is recorded below.
The complete adapter capsule preserves 173 members and 9,671,526 payload
bytes, including all 31 candidate and 28 original source files, complete raw
observations and three original process histories. Every member has full
byte/mode readback. The single negative-test symlink is retained as an explicit
regular JSON descriptor without following or modifying the original link;
its stable nanosecond metadata retains its original precision.

The [nsecs-to-jiffies shared integration](../validation/native-linux-nsecs-to-jiffies-hz-integration-20261223/source-r1/README.md)
now passes 154 source controls against 240 unchanged explicit inputs. It adds
the eighteenth ordinary time component, the tenth bounded source-launcher
branch and its Make/CI entries. The previous 142 controls remain represented
by 111 whole shared methods, three complete parent restorations and 28
unchanged adapter methods; 12 nsecs integration checks are new. All 240
inputs were actually read, and all 34 loaded project modules retain their
complete byte and mode identities. The source run performed zero compiler,
decoder, gate, native-load, native-call or guest operations. Its 118,624
synthetic observations cover the complete output roots; native execution
and saved replay remain a separate exact-candidate acceptance step. Original
requests, full streams, preparation and source reports, whole source inverses
and both independent source/actual-result reviews are retained. The original
nsecs source21 and adapter16 suites were not repeated by this integration run.

The [exact remote nsecs-to-jiffies native campaign](../validation/native-linux-nsecs-to-jiffies-hz-v1-20261223/remote-ci-0b8c436b/README.md)
at `0b8c436b` now retains 118,624 actual calls over all 14,828 cases and
offsets 0–7, with 8,960,048 complete root/guard bytes compared. All 19 workflow
jobs succeed. The two identical 6,456-byte subject objects retain two exports
and 4,968 bytes of executable text; required stack is 14,416 / 16,432 bytes
within the unchanged 65,536-byte policy. Original saved replay rechecks all
118,624 calls and adds no compiler, decoder, library load or native call.
All 99 fixed build sources, 28 build artifact rows and two host outputs match
the complete original archive members. The original ZIP preserves 368 members
and 346,816,495 payload bytes. Its 12,936,234 original bytes are published as
two ordered raw parts with actual successful Git receipts and the unchanged
official SHA256; the initial whole-file request-size failure remains recorded.
Seven original reports, complete job logs, all source/observation streams and
the 237,248-row native journal remain recoverable. This closes the ordinary
machine qualification of these two supplied-value exports. Live timekeeping,
clock syscalls and full kernel integration remain open.

The [limits native adapter source increment](../validation/native-linux-clocksource-limits-v1-20261223/native-adapter-source-r1/README.md)
passes 14 independent data controls, retaining all 4,910 original cases, complete
scalar words and both little-endian u64 output fields. Its 31-file source set
remains unchanged. At that adapter stage, the 39,280-call native campaign remained planned;
the exact `4f0725a2` native result and independent readback are recorded below.
Its 1,936 scalar repetitions carry no physical buffer-alignment coverage.
The full adapter capsule preserves 214 members and 5,276,133 payload bytes,
including all original records and the first archival-reader failure; every
member has complete byte/mode readback. Packaging adds no test or native calls.

The [limits shared integration source campaign](../validation/native-linux-clocksource-limits-integration-20261223/source-r1/README.md)
now passes 130 controls against 196 fixed inputs. It adds the sixteenth time
component to the shared runner, source launcher, Make target and automatic CI
matrix while preserving the static admission helper. The new controls retain
4,910 cases and 39,280 synthetic observations, including 37,344 mutable-view
observations and 1,936 scalar repetitions with no buffer-alignment credit.
All input bytes and modes remain unchanged. The original limits26 and separate
adapter14 suites were not rerun in this local source campaign.

The [exact remote limits native campaign](../validation/native-linux-clocksource-limits-v1-20261223/remote-ci-4f0725a2/README.md)
now passes build, 39,280 actual calls and 39,280 saved rechecks at `4f0725a2`.
Its 99-file build closure produces two identical 7,608-byte objects, three
exports and 5,721 bytes of unchanged executable text. The maximum standalone
stack requirement is 15,568 bytes within the unchanged 65,536-byte policy.
The host compares 3,119,216 complete root/guard bytes; its 1,936 scalar
repetitions receive no buffer-alignment credit. All 17 time64 jobs and the
same-candidate elapsed workflow pass. The complete original limits ZIP retains
415 members and 149,590,424 payload bytes, including all actual observations,
78,560 journal records, source/build inputs and original reports. All members
were read back as data without additional native execution. The separate
elapsed job again passes 50,118 actual calls and 50,118 saved rechecks.

The [independent limits native readback](../validation/native-linux-clocksource-limits-v1-20261223/ci-4f-readback-r1/README.md)
independently checks every one of the 415 original ZIP members, all 99 source
inputs, nine qualified tool files, three complete ABI records and all 39,280
native and saved observations. Its full 78,560-event journal comparison retains
case order and all 3,119,216 root/guard bytes. Reader R1's actual failed tuple
assumption is preserved; R2 corrects that assumption to the three original ABI
records and passes with zero new project or machine execution. The complete
99-member reviewer capsule retains six original process histories and the
public root reader's 13 files, with complete byte/mode readback. Original native
counts are not increased by this independent data review.

The complete limits source capsule preserves 885 members and 109,970,665
payload bytes: all 196 current inputs and snapshots, both original parent input
groups, the original process records, complete raw synthetic observations,
independent reviews and full pack derivation. Every archived member was read
back against its original bytes and mode. Packaging adds no source, model or
native execution.


The complete cyc2ns native capsule now preserves 311 archive members and
53,468,656 payload bytes. The elapsed R2 host/saved capsule preserves 108 members
and 84,455,822 payload bytes, with the 983-member object capsule explicitly
bound as its source/tool/build dependency. Both preserve original wide-integer
observations, full process streams and per-member byte/mode readback. Packaging
does not add native execution or resolve the first elapsed launch's UNKNOWN
history.

The [independent elapsed CI entry](../validation/linux-clocksource-elapsed-ci-20261222/source-r1/README.md)
passes all 33 existing source/native-support tests through its new isolated
runner. Its Make dry run expands source controls, fixed-tool restoration,
three-object admission, guarded host execution and saved replay in sequence.
The [exact remote push at 22e35168](../validation/linux-clocksource-elapsed-ci-22e35168-20261222/README.md)
now passes all 33 source controls, qualified-tool restoration, three-object build,
50,118 public calls, 50,118 saved rechecks and complete artifact upload.
The remote result retains its own execution identity and original complete log.

The [earlier remote time64 checkpoint](../validation/linux-time64-ci-d2fecbfd-20261223/README.md)
retains nine successful workflow jobs at `d2fecbfd`. The subsequent
[13-component checkpoint](../validation/linux-time64-ci-90ea03b1-20261223/README.md)
records all 14 jobs successful at `90ea03b1`, including the separate readonly-alias
job. Original complete API run and jobs responses are preserved for both.
The next [14-component checkpoint](../validation/linux-time64-ci-39ee5aac-20261223/README.md)
records all 15 jobs successful at `39ee5aac`, including readonly-alias.
Qualification remains tied to each exact workflow source candidate.

The [typed openat host entry](native-ext2-typed-openat-v1-host.md) consumes the
existing eight-object graph. Its 225 independent cases exercise the ordinary
captured-path entry, with actual state bytes retained. The separate
[continuous lifecycle](native-ext2-typed-openat-v1-lifecycle.md) passes 105 native
calls across three geometries, followed by independent saved replay and 28
controls. Actual user-pointer capture, general permission/mount semantics and
default-runtime syscall routing remain integration edges.

| Current integration edge | Required next evidence |
| --- | --- |
| Value/arithmetic helpers to kernel time | Clock-source ownership, signed/overflow policy at callers, timekeeping state updates and actual clock syscall copyout/error behavior |
| Typed openat to descriptor lifecycle | Three bounded native init/open/read/dup/close/reuse flows now pass on retained allocations; general descriptor limits, interleaving, permissions and syscall integration remain open |
| Captured path to user syscall | Real usercopy, original syscall/frame binding, caller stack capacity and fault/refusal behavior |
| Ordinary graph to default kernel | Exact complete-image provider composition, native/foreign provenance, unchanged stack policies and actual guest runs |
| Local validation to CI | All 18 time jobs and the elapsed workflow pass at `f8b221d3`; later source candidates retain their own exact workflow acceptance requirement |

The [jiffies64-to-units HIA source increment](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/source-r1/README.md)
adds two supplied-HZ exports and passes all 24 original source controls.
Its 27,122 corpus observations include all 12,276 admitted profiles per export;
36 literal rows are checked at eight offsets. Positive binary GCD and the
inherited 64-round divider preserve reduced unsigned multiplication wrap
before floor division. Milliseconds retain all 64 result bits.
All 29 source files remain unchanged, with 28 functional reads and five loaded
project modules. The seven complete original JSONL streams total 70,225,950
bytes. Actual typed counters retain 28,104 attempts and 28,093 returns; eleven
intentional fuel refusals explain the difference. This checkpoint adds zero
compiler, decoder, gate, native load/call or guest execution. Native adapter,
shared integration and actual machine qualification remain subsequent steps.

The [jiffies64-to-units native adapter](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/native-adapter-source-r1/README.md)
passes all 16 new data/ABI controls against 35 unchanged source files and 33
exact functional reads. It preserves every original corpus field and raw u64
word, all 19 author-data pins and the complete output on refusal. Its three
original streams retain 27,122 synthetic corpus records, 288 literal records
and 12 corrupt-observer witnesses; these add no machine calls. All 29 original
source24 inputs and the shared runner remain unchanged. The independent
[source24 saved-data peer](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/source-r1/independent-actual-peer.json)
fully reads all seven original integer JSONL streams and 29 source/snapshot
pairs without rerunning the interpreter or oracle. Shared registration and
the planned 216,976-call native campaign remain subsequent steps.

The [complete source24 evidence capsule](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/source-r1/manifest.json)
now preserves all 189 original payload members, totaling 73,872,176 bytes,
including all seven raw observation streams and the four original durable jobs.
Every archived byte and POSIX mode was reread and compared; all 29 source/snapshot
pairs remained unchanged. The archive is 2,436,708 bytes and is stored in Git with
its manifest, complete readback, original pack command records and actual capture
receipts. The failed archival inventory R1 and corrected R2 are both retained.
Archival work reran no source tests, interpreter, compiler or machine code.

## LP64 jiffies-to-units source qualification

The [three-export LP64 increment](../validation/native-linux-jiffies-to-units-hz-v1-20261223/source-r2/README.md) preserves the Linux
unsigned32 millisecond and microsecond results, including wrapped u64 product
and millisecond rounding. Its nanosecond export widens the already narrowed
microseconds before multiplying by1,000. All26 source controls pass over41,121
corpus records and576 independent literal observations. All33 input files keep
the same complete bytes and modes, with32 functional source reads and5 loaded
modules. Actual interpreter counters are42,721 calls and42,706 returns; the15
intentional refusals include12 explicit fuel cases and3 nonterminating mutants.

The independent saved-data peer reads the complete seven original JSONL streams:
116,328 rows,115,282,660 bytes and4,053,895 integer nodes. It verifies every stored
corpus/golden root and guard and all33 source/snapshot pairs without rerunning
an oracle, source interpreter or machine code. Reports and original process
responses are published; full remote raw-stream archival remains pending.

This adds the twenty-first mapped HIA time-source file. Native adaptation,
automatic build/CI registration and machine acceptance remain the next component
steps; the source campaign adds zero compiler,decoder,gate,native or guest calls.
The full17-gate,422-syscall and347-family inventories retain their prior statuses.

The [LP64 native adapter](../validation/native-linux-jiffies-to-units-hz-v1-20261223/native-adapter-r1/README.md)
now passes all 16 independent adapter controls. Both raw input words, Linux u32
narrowing, nanosecond ordering, complete output bytes and refusal results survive
the runner mapping. All 39 input files remain unchanged, including the original
33-file source tree; the run identifies 37 functional paths and four modules.
Its three original streams retain 41,121 synthetic corpus observations, 576 literal
observations and 12 refusal witnesses, totaling 24,389,238 bytes. Original requests,
full reports, inner/outer logs and whole source ancestry are published. The planned
328,968 machine calls remain unexecuted; shared build/CI registration is the next
component step. The adapter controls rerun no source26 interpreter campaign.

## Supplied-HZ jiffies64 shared integration

The [nineteenth ordinary component](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/native-integration-source-r1/README.md)
now passes all 169 shared source controls, including the original 154 methods and
15 current-component checks. The runner registration, original source24 launcher,
Make target, workflow matrix and both event path filters are integrated. All 260
input files remain byte-for-byte and mode-for-mode unchanged; the actual audit
records 37 declared project modules and zero failures or errors.

The new checks produced 216,976 synthetic full-output observations at eight byte
offsets, with 216,176 successes, 800 refusals and 16,386,936 compared output/guard
bytes. These are source/model observations. Their 140,608,808-byte raw JSONL
remains frozen with full archival transport pending. Original requests, full
reports, inner/outer streams and independent result review are published.

The R2 preparation failure and R3 outer failure remain intact. R3's inner suite
passed 169 tests but did not write its required report; R4 restored the exact
parent writer and matching inverse metadata, then passed the complete outer
check. The first native CI at f8765870 subsequently passed source169, source24
and the 455-member tool restoration, then stopped when compile-0 returned 2
with empty stderr. [Its complete log and original API records](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/ci-f8765870-first-failure/README.md)
are retained. The [independent artifact readback](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/ci-f8765870-first-failure/artifact-readback/README.md)
now records all 224 ZIP members and the original 9,160-byte compiler stdin,
which exactly matches the published source. The original compiler returned 2
with empty stdout and stderr. Separate source and pinned-compiler analysis
found a repeated function-wide SSA definition; corrected compilation remains
pending. Both readback attempts and the original failure are retained, and
large-ZIP Git upload remains pending. Actual machine calls and saved replay
were not reached. This source increment
changes no whole-system gate, syscall, source-family status or completeness flag.

## LP64 jiffies-to-units shared integration

The [twentieth ordinary component](../validation/native-linux-jiffies-to-units-hz-integration-20261223/source-r1/README.md)
passes all 184 shared source controls. The retained 169 methods and 15 new
component checks cover the three original export mappings, source26 launcher,
Make target, CI matrix and both workflow event path filters. All 283 input files
remain byte-for-byte and mode-for-mode unchanged; 40 declared project modules
were observed. The complete suite passed in 110.482 seconds with zero failures
or errors.

The new checks produced 328,968 synthetic full-output observations at eight byte
offsets, including 328,032 successes, 936 refusals and 25,130,916 compared
output/guard bytes. The 208,751,736-byte raw JSONL is frozen and independently
identified; its full archival transport remains pending. Original preparation
and execution requests, full reports and streams, the independent review and
the root's actual-result review are retained. The earlier source26 and adapter16
campaigns were not rerun.

These results qualify source/model integration. Actual ordinary native build,
calls and saved replay are assessed separately by the existing CI workflow.
This increment changes no whole-system gate, syscall, source-family status or
completeness flag.

## Milliseconds/microseconds-to-jiffies source qualification

The [original R2 source campaign](../validation/native-linux-units-to-jiffies-hz-v1-20261223/source-r2/README.md)
passes all 26 controls over 39 unchanged source files, 38 functional paths and
five project modules. Its two supplied-value HIA exports preserve the fixed
Linux LP64 branches, low-u32 input normalization, millisecond bit-31 guard,
strict reverse saturation thresholds and exact BC fixed-point rounding.
All 12,276 admitted HZ profiles are represented for each conversion.

The original report retains 52,473 corpus observations, 928 literal observations
and complete coefficient, GCD, divider, mutation, parser and property streams.
Actual typed-interpreter counters are 54,341 calls and 54,335 returns; the six
intentional bounded refusals remain explicit. The eight original JSONL files
total 182,187,278 bytes and passed whole-file identity checks. Their complete
remote archival remains pending. Original installation, preparation and source
requests, authoritative terminal states, complete streams and the earlier R1
preparation failure are preserved separately.

The [root actual-result review](../validation/native-linux-units-to-jiffies-hz-v1-20261223/source-r2/root-actual-review.json)
checks all 39 manifest/before/after identities and the complete 26-method result.
The next component edges are native ABI adaptation, compilation, machine calls
and saved native replay. This source campaign adds no native or guest execution
and changes no whole-system acceptance status.

## Forward supplied-HZ adapter: 16 source/model controls passed

The [forward adapter qualification](native-linux-units-to-jiffies-hz-native-adapter-qualification.md)
connects the two source-qualified milliseconds/microseconds-to-jiffies exports to
the ordinary native case interface. The actual isolated run passed all 16 controls
over 45 unchanged physical inputs, 43 functional paths and four loaded project
modules. Six published candidates match the executed manifest.

The controls cover 52,473 model corpus inputs, 928 literal observations and 12
pin-refusal observations, including low-u32 arguments, the LP64 saturation bound,
strict reverse saturation and the original branch-specific conversion rules.
The original source26 campaign was not rerun. The three adapter raw streams
contain 53,413 rows and 31,359,641 bytes; their identities are retained in the
[raw index](../validation/native-linux-units-to-jiffies-hz-native-adapter-20261223/source-r2/raw-pending-index.json), while full archival transport
remains pending.

The [original report](../validation/native-linux-units-to-jiffies-hz-native-adapter-20261223/source-r2/source-report.json),
[command records](../validation/native-linux-units-to-jiffies-hz-native-adapter-20261223/source-r2/source-command-records.json) and
[root review](../validation/native-linux-units-to-jiffies-hz-native-adapter-20261223/source-r2/root-actual-result-review.json)
retain the actual source/model result. The adapter's 419,784-call machine plan
awaits native execution; this checkpoint adds no machine or guest qualification.
The 22 mapped time-source files and all whole-system, syscall and family gates
remain unchanged.

## Function-wide SSA qualification for supplied-HZ jiffies conversions

The [SSA correction and original source qualification](../validation/native-linux-jiffies-units-ssa-20261223/source-r1/README.md)
renames the rational-branch result in both HIA implementations while preserving
all arithmetic. The source authors and text interpreters now reject duplicate
SSA definitions across the complete function. The revised jiffies64 campaign
passes 26 controls and the revised LP64 jiffies campaign passes 28 controls,
including 68,243 combined main-corpus observations. All 29 and 33 physical input
files retain their exact bytes and modes after execution. The original reports,
full test streams, preparation records, exact requests and root readback are
published with the ten revised source files.

The original compiler failure remains recorded at its original candidate. Its
exit code 2 and empty streams are preserved; the duplicate-name diagnosis comes
from the separate source review. At that source checkpoint, revised native compilation, actual machine
calls, saved native replay and synchronization of shared source pins were still
open. The later shared199 and ordinary-native checkpoints below record their
subsequent qualification. Fourteen complete raw observation streams remain on the original host;
full raw archival remains pending. The time-source mapping stays at 22 files,
and no whole-system gate, syscall row or source-family obligation is promoted.

## Supplied-HZ jiffies, timespec64 and clock conversions: source qualification

The [original source report](../validation/native-linux-jiffies-clock-hz-v1-20261223/source-r1/report.json) records 26 passing controls over 46 unchanged source files, 45 functional read paths and five project modules. The four HIA entries implement `jiffies_to_timespec64`, `jiffies_to_clock_t`, `clock_t_to_jiffies` and `jiffies_64_to_clock_t` for the pinned LP64 target and supplied HZ from 12 through 12287. All value bits are preserved. The timespec output is 16 bytes; the clock outputs are 8 bytes.

The original campaign covers 53,892 corpus rows, 896 literal observations, all 12,276 supported profiles, 81 divider traces, 32 actual HIA semantic mutants, 28 parser refusals, 494 property rows and 134 source/carrier refusal rows. Its 55,552 interpreter calls and 55,543 normal returns preserve nine intentional bounded refusals. Complete original request/exit records and streams are in [source-command-records.json](../validation/native-linux-jiffies-clock-hz-v1-20261223/source-r1/source-command-records.json). All eight raw-stream identities match the report; their 64,945,002 original bytes remain on the host pending complete archival.

The [fixed-main comparison](../validation/native-linux-jiffies-clock-hz-v1-20261223/source-r1/fixed-main-input-comparison.json) establishes 29 new paths and 17 unchanged retained paths. The new source raises the time-family mapping to 23 HIA files. Native adapter/build qualification, host calls, saved machine replay and live timekeeping integration remain open for this component. This source result changes no whole-system gate, syscall or source-family completion status.

## SSA-corrected jiffies conversions: ordinary native qualification

The [completed native summary](../validation/native-linux-jiffies-units-ssa-20261223/ordinary-native-r1/summary.json) records two successful ordinary builds, two native campaigns and two saved verifications for the five jiffies64 and LP64-word exports. The frozen sources passed their original 26 / 28 source controls before these machine stages. The shared runner's subsequent 199-control integration has also been published.

| Component | Native calls | Saved observations rechecked | Compared complete root/guard bytes | Required stack |
| --- | ---: | ---: | ---: | ---: |
| jiffies64 to milliseconds/nanoseconds | 216,976 | 216,976 | 16,386,936 | 16,240 B |
| LP64 jiffies to milliseconds/microseconds/nanoseconds | 328,968 | 328,968 | 25,130,916 | 17,056 B |

All six original processes have authoritative exit 0, complete streams and all 13 durable job files. The two compiled object/shared-library pairs, complete compiler and decoder streams, source/tool/build identity readbacks and original host/saved reports are retained in this directory. Each native campaign loaded one sealed ordinary library and exercised every output alignment from 0 through 7. Saved verification reread the complete original journals and observations and added zero subject executions.

The saved verifier's unchanged Python implementation materializes its input records. Its original 1 GiB requests were never executed. Before either saved process ran, root reviewed the real file sizes and released a first request with 8 GiB and a distinct identity; only memory and operation identity changed. The successful result belongs to those revised requests. The original four JSONL files total 500,286,560 bytes, remain at their recorded host paths, and were checked by the saved verifier. Complete raw archival remains pending.

This closes ordinary component build, host execution and saved verification for these five exports. Live kernel timekeeping, boot integration and the broader whole-system gates retain their existing status. The [root final review](../validation/native-linux-jiffies-units-ssa-20261223/ordinary-native-r1/root-final-review.json) records the original-job checks and the disjoint reconciliation onto the newer shared199 main commit.

## Clock conversion native adapter: 16 source controls passed

The [clock conversion adapter](../validation/native-linux-jiffies-clock-hz-v1-20261223/native-adapter-r2/README.md) now
preserves all four exports, their original raw HZ/scalar inputs and complete
8- or 16-byte outputs for a prospective ordinary native campaign. Its actual
source run passed **16 controls**, with 53 unchanged physical inputs,
51 functional inputs and four loaded project modules. It retained 53,892
corpus rows, 896 literal-offset rows and 53 synthetic refusal rows.

The first run's five failures remain recorded. A single assertion repair makes
Python Boolean return mutations reach the existing strict integer validator;
the adapter, HIA implementation and all required witnesses stay unchanged.
The rejected preparation draft and its six corrected metadata fields are also
preserved. Seven new adapter/document/fixture paths are published here. The
shared runner and workflow remain unchanged; the actual machine-code campaign
is the next component step. Full JSONL archival remains pending for the
33,810,621 original bytes. No whole-system gate or source-family status changes.

## Unsigned integer conversion: 14 source controls passed

The pinned Linux `lib/kstrtox.c` conversion now has a [complete HIA source
component and original execution record](../validation/native-linux-kstrtoull-v1-20261223/source-r1/README.md).
It supplies `native_linux_kstrtoull_v1` with five functions, 48 blocks and
217 instructions. The implementation preserves the low-32-bit radix, base-1
zero behavior, optional plus, prefix fixup, first-NUL termination, one final
newline, sticky overflow priority and unchanged output on error within the
declared captured-view ABI.

All 14 source controls passed. The original run retained 6,351 corpus rows,
288 literal-offset rows, 2,875 property rows, 23 actual semantic mutants and
12 parser refusals. All 29 inputs matched both original before/after
snapshots and fresh host identities; five project modules were loaded.
The original interpreter counters remain 9,536 calls and 9,534 returns.
This delivery adds 28 source/data paths and retains one existing compiler
lock. Ordinary native build and execution remain the next component phase.

The five complete JSONL originals total 34,418,302 bytes and remain at their
recorded host paths with verified identities; transfer of their full bodies
is pending. The original process had no stdin and contains 12 durable files,
all preserved. The [root final review](../validation/native-linux-kstrtoull-v1-20261223/source-r1/root-final-review.json)
records the fourteen actual-data consistency checks. The inventory has no
`lib` family row; this component is recorded here without assigning it to
an unrelated subsystem or changing a whole-system gate.

## Boolean prefix conversion: 16 source controls passed

The pinned Linux `lib/kstrtox.c:kstrtobool` helper now has a [complete HIA source component and original verification record](../validation/native-linux-kstrtobool-v1-20261223/source-r1/README.md). Its one function contains 18 blocks and 65 instructions with 86 function-global SSA values. It preserves Linux's accepted true/false prefixes, ignores the unused suffix, checks the exact one-byte output before input access, and leaves complete input/output roots unchanged on failure.

The original 16 controls all passed with 19 unchanged inputs and five loaded project modules. They retained 66,052 corpus observations, 440 literal-offset observations, 6,610 properties, 24 actual HIA mutants, 18 parser refusals and 28 Python/observer/pin refusals. The 73,152 interpreter calls and 73,148 normal returns preserve four intentional exceptional executions; their [counter attribution](../validation/native-linux-kstrtobool-v1-20261223/source-r1/counter-attribution.json) identifies three unsafe mutants and one insufficient-fuel refusal. No compiler, native code or guest ran in this source phase.

This delivery adds 18 component/source-data paths and retains the existing Disjoint compiler lock. All 12 original durable process files, complete stdout/stderr and the two reports are preserved. Three small original JSONL streams totaling 98,086 bytes are archived in full. Three larger streams totaling 123,957,719 bytes remain at their recorded host paths with fresh complete-file identities; their body archival is pending. The [root final review](../validation/native-linux-kstrtobool-v1-20261223/source-r1/root-final-review.json) records 19 checks against original evidence. Native build and execution remain the next phase. Existing family and whole-system gate statuses are unchanged.

## Clock conversions: ordinary native and saved verification passed

The [four supplied-value clock conversion exports](../validation/native-linux-jiffies-clock-hz-v1-20261223/ordinary-native-r1/README.md) now complete their original preparation, ordinary build, native execution and saved-verification stages. Two independent subject compilations produced identical source and object bytes. The object and shared library contain identical 11,823-byte executable text and 1,312-byte four-export metadata, with no imports, undefined symbols or call relocations. The unchanged ordinary stack calculation requires 24,208 bytes within its fixed 65,536-byte allocation.

The original native campaign made **431,136 calls**, with **107,784 per export** over 53,892 source cases at eight output offsets. It compared **33,804,624 complete root-and-guard bytes**. One sealed subject-library load and all four expected export addresses were observed. The original saved verifier rechecked all **431,136** records with zero new compiler, decoder, library-load or subject-call events. All five original stage processes exited successfully with complete streams. The 291 frozen build/source/tool/snapshot identities and all three original host output identities remained unchanged.

The [root final review](../validation/native-linux-jiffies-clock-hz-v1-20261223/ordinary-native-r1/root-final-review.json) contains 22 final checks and retains the earlier full-stage reviews. The 413,378,248 bytes of original journal and observation files remain at their recorded host paths with stable complete-file hashes and version tokens; full archival is pending. Existing source26 and adapter16 results were reused without rerunning those suites. This closes ordinary supplied-value qualification for these four exports. Hardware-clock advancement, live timekeeping and full-system integration remain open, with all whole-system gate statuses unchanged.

## Signed integer conversion: 19 source controls passed

The pinned Linux `kstrtoll` captured-input profile is now implemented in HIA as
five functions, 53 blocks, 235 instructions and 346 function-global SSA values.
Its original **19 source controls passed** with 30 unchanged input files and five
loaded project modules. The original suite produced **12,764 corpus rows**, 512
literal observations (64 facts at eight source offsets), 4,563 property rows,
33 observed semantic mutants and 12 parser refusals. The readonly input capture,
raw-u64 base and eight-byte mutable result retain the `[6,1,7]` ABI with five
flattened words. Single signs, negative zero, signed64 endpoints, one trailing
LF and first-NUL termination are checked, including unsigned overflow before
tail syntax before signed range. Both complete roots stay unchanged on failure.

The original job `1a2a58dd57c-d253-170d3` exited zero with all 329/0 outer and
75/2,805 inner stdout/stderr bytes retained. Its 17,869 calls and 17,867 returns
preserve two intended exceptional executions: the instruction-fuel refusal and
one checked-byte-load mutant refusal. Root reconciled 88 file metadata records,
18 complete originals, the 37 stable source/inline inputs reused from PREP,
all 33 original mutant observations, and the 12 parser refusals. Original wide
integer values remain in the original report/JSONL bytes.

Evidence: [source qualification](native-linux-kstrtoll-v1-source-qualification.md),
[original reports and commands](../validation/native-linux-kstrtoll-v1-20261223/source-r1/README.md),
[root final review](../validation/native-linux-kstrtoll-v1-20261223/source-r1/root-final-review.json).
The two smaller streams total 134,171 archived bytes. The other three originals
total 63,901,830 bytes, retain complete file identities and exact host paths, and
still require bulk body archival. No compiler, decoder, gate, native load/call,
syscall, default path or guest was executed for this source checkpoint. Native
adapter and machine qualification are the next component work. Existing
source-family, syscall and whole-system acceptance states remain unchanged.


## Clock original raw evidence: complete lossless archive published

The earlier ordinary clock campaign's pending full JSONL transfer is closed.
The original journal contains **128,371,568 bytes / 862,272 lines**; observations
contain **285,006,680 bytes / 431,136 lines**. The archive-only job fully read,
compressed and decompressed these exact originals, matching their whole SHA-256,
byte counts, newline counts and final newlines. Original versions and modes were
preserved. No source suite or machine campaign was rerun.

Root independently reconstructed all **312 original compressed-file pages**,
verified their contiguous offsets, versions and chunk/full SHA and Git identities,
and checked all **17,710,139 bytes** of the recombined observations gzip.
The complete compressed archive totals **20,349,537 bytes**. Journal is one actual
Git object. Observations are two exact contiguous Git parts, 9,000,000 and
8,710,139 bytes, because the single Base64 request exceeded the connector body
limit. The original whole-object create failure is retained and its computed Git
identity is explicitly distinguished from the actual part objects.

[Archive manifest and recovery instructions](../validation/native-linux-jiffies-clock-hz-v1-20261223/ordinary-native-raw-r1/README.md),
[original archive report](../validation/native-linux-jiffies-clock-hz-v1-20261223/ordinary-native-raw-r1/report.json), and
[root full-byte review](../validation/native-linux-jiffies-clock-hz-v1-20261223/ordinary-native-raw-r1/root-final-review.json)
retain the original command/terminal records, all 13 durable job files, 18 stable
file identities, nine complete response-page wrappers, and exact transport errors
and recoveries. Binary Git readback is unsupported by this connector; complete
original-byte proofs and actual create responses are bound explicitly. The prior
native stage documents remain unchanged historical records. Source-family,
syscall, default-path and whole-system acceptance statuses gain no machine credit
from this archive operation.


## Unsigned kstrtoull native adapter: 16 actual data controls passed

The [adapter source campaign](../validation/native-linux-kstrtoull-v1-20261223/native-adapter-source-r1/README.md) passed all 16 tests in 5.066 seconds with 38 unchanged physical inputs, 36 functional reads and four loaded project modules. Its synthetic eight-offset matrix retained 50,808 observations, plus 288 fixed literals and 28 refusals. The [root review](../validation/native-linux-kstrtoull-v1-20261223/native-adapter-source-r1/root-final-review.json) binds the actual job, all source identities and the complete original report and streams. Native compilation, loading, calls, text interpretation and guest execution were zero; the private runner is still a proposal. Ordinary BUILD/RUN/SAVED, full raw archive and remaining source durable capture remain open. Whole-system, syscall and source-family statuses are unchanged.

## Signed kstrtoll native adapter: 19 actual data controls passed

The [signed adapter campaign](../validation/native-linux-kstrtoll-v1-20261223/native-adapter-source-r1/README.md) passed all 19 tests in 10.130 seconds. Its 42 physical inputs and exact 40-path functional closure stayed unchanged; four project modules retained 102,112 synthetic observations, 512 literals, 28 refusals and 328 signed-specific observations. The [complete original report](../validation/native-linux-kstrtoll-v1-20261223/native-adapter-source-r1/report.json), all 13 source-job durable originals and full rejection JSONL are archived. Native and text-VM execution remain zero. Ordinary BUILD/RUN/SAVED, the three large raw streams and independent full PREP stdin-file capture remain open. No whole-system, syscall or source-family status changed.

## Complete source-family leaf accounting: 659 obligations

The [complete leaf accounting increment](../validation/linux-source-family-inventory-20261223/source-r2/README.md) assigns
all **96,081 tracked leaves** in the fixed Linux source tree exactly once.
The former 347 subtree obligations accounted for 61,820 leaves and omitted
34,261. The new 312 obligations cover 17 previously absent top-level roots,
direct leaves in the original seven roots, and repository-root leaves.
Every original obligation, status and evidence entry is preserved; the additions
are all NOT_IMPLEMENTED. The current ledger is four IN_PROGRESS and 655
NOT_IMPLEMENTED, with 635 subtree families and 24 direct-leaf buckets.

The new generator and coupled closure check passed **16 actual inventory tests**
in 4.861 seconds. The complete closure controls also rejected 16 malformed
manifests, passed 27 candidate-binding controls, and held one false-completion
claim. All 13 declared source inputs were byte- and mode-identical afterward.
The full reports, original tool responses, exact qualified coverage and all 13
source-job durable files are archived. Eight exact insertion slices preserve
all prior coverage text, including the later signed-adapter checkpoint.

This closes omitted-leaf accounting only. The semantic Kconfig inventory,
complete blob-content review, architecture ABIs and whole-system behaviors
remain open. The 17 system gates, 422 syscall statuses, 23 mapped time sources,
`inventory_complete=false` and `full_rewrite_complete=false` are unchanged.

## Whole-system gate map

The status below reproduces the ledger. The last column gives the acceptance
boundary that still needs implementation and independent evidence.

| Gate | Status | Remaining acceptance boundary |
| --- | --- | --- |
| Source/configuration/ABI inventory | IN_PROGRESS | Evaluated Kconfig, all architecture ABIs, generated/exported UAPI and resolved hardware IDs for the full pinned tree |
| HIA target purity | IN_PROGRESS | HIA provenance for every executable target section, including remaining boot, entry and runtime decisions |
| Kernel HIA machine semantics | IN_PROGRESS | Privileged and exception behavior, MMIO/I/O, atomics/fences, SMP ordering, static storage and freestanding ABI support |
| Reproducible whole-kernel build | IN_PROGRESS | Independently reproduce the same complete image from all pinned inputs without runtime downloads |
| Architecture/platform boot | IN_PROGRESS | Boot, CPU/memory initialization, exceptions and clocks across every applicable architecture and platform |
| Physical/virtual memory | IN_PROGRESS | Complete ownership/allocation, COW, cache/reclaim, swap, NUMA, hotplug, OOM and DMA/IOMMU behavior under faults and concurrency |
| Scheduler/processes | IN_PROGRESS | Preemption/SMP, timers, context and FPU state, clone/fork/exec/wait, signals, restart, affinity and accounting |
| Linux user ABI | IN_PROGRESS | Native and compat syscall behavior, structures/errno, ioctl/netlink, procfs/sysfs and vDSO differential acceptance |
| VFS/filesystems | IN_PROGRESS | General path/permission/symlink/mount/cache behavior and all baseline filesystem families, including persistence/crash checks |
| Block/storage | IN_PROGRESS | Queue/partition/discard, hotplug, timeout and recovery behavior across actual device paths |
| Networking | IN_PROGRESS | Sockets, protocol states, routing, netfilter, namespaces, congestion and hostile input/interleaving behavior |
| Drivers/platform services | IN_PROGRESS | Full driver/hardware inventory with initialization, I/O, shutdown, suspend/resume, DMA/IRQ and recovery |
| Security/isolation | IN_PROGRESS | Credentials/capabilities, LSM, seccomp, namespaces/cgroups, key management and enforced user/kernel/resource isolation |
| Concurrency/ordering | NOT_IMPLEMENTED | Interrupt/SMP races, preemption, lock ordering, RCU and memory/device ordering with independent litmus/torture evidence |
| Upstream acceptance suites | NOT_IMPLEMENTED | Applicable complete kselftest/LTP/subsystem manifests on reference Linux and HeptaKernel, retaining every failure/skip/timeout |
| Unmodified whole-system workloads | NOT_IMPLEMENTED | Distribution boot and unchanged applications/development workloads with persistence/networking/reboot and duration evidence |
| Complete HIA closure | NOT_IMPLEMENTED | Every preceding gate and obligation accepted at the same exact complete candidate |

The active host has qualified Core/Views/Disjoint HIA tools restored from the
existing locked capsule. It can compile and execute ordinary native components.
The subsequent [QEMU runtime recovery](../validation/qualified-qemu-recovery-20261223/README.md)
restores the exact committed emulator, loader, libraries and firmware and
passes the original qualifier plus one version query. This closes local
artifact access; the recovery itself adds zero guest executions. The earlier
ordinary-host campaigns retain their original zero-guest attribution. Actual
guest/image qualification is now executable work. Disk-pressure failures are
retained separately from successful runs. Neither elapsed time nor scheduled
follow-up tasks changes these acceptance boundaries.

## Checkpoint 245 — Physical capture candidate and original owner raw closure

The new 18-function HIA capture source derives the selected frame from the actual slot cell, builds B464 plus raw160 in a private 624-byte output, then publishes the marker. Static author, source-shape and independent reviews pass 5,162, 9,824 and 29,500 checks. Five late/output-race refusals and two external-exclusion counterexamples remain in its data. The whole source retains the old 66-instruction block and is not claimed ordinary-VM compatible or physically executed.

Complete owner-plan raw semantics are now reviewed: 37,267,376 bytes, 818 rows, 338 plan attempts, 71 successful plans, 262 ordinary refusals, 5 admission refusals and 71 gate postconditions. The original full reader passed 1,365 checks. Root accepted its original receipts with 1,491 checks, 40 restored request/response strings, 14 callback GETs, 12 binary CREATE acknowledgements and 64 captured pages. This used the completed SOURCE and archive, with no reruns.

Next: real registration/epoch allocation, cooperating owner writers, transaction stability, frame lifetime and terminal handoff; then physical qualification and default integration. IRQ complete raw consumption is in progress separately. Existing Linux gate, syscall, family and inventory states remain unchanged.

Evidence: [row map](../validation/x86-owner-binding-capture-v1/checkpoint-245/row-map.json), [root result](../validation/x86-owner-binding-capture-v1/checkpoint-245/root-result.json), [replay guide](../validation/x86-owner-binding-capture-v1/checkpoint-245/REPLAY.md).

## Checkpoint 246 — Exact registration epochs and IRQ raw closure

R80 initialization, exact full-u64 epoch acquisition/release and held capture are implemented as an isolated HIA candidate, preserving eighteen parent functions. Author, shape and independent static reviews pass 2,115, 13,247 and 6,367 checks. Full guarded stacks are excluded from registration/capture buffers. Late magic is not initialization success; old uncooperative writes remain an explicit external race.

The existing IRQ SOURCE and archive now have one independent complete raw replay: 35,693,593 bytes, 1,564 rows, 782 outcomes, 162 eligible inputs, 620 refusals, and zero stores/loans. The full reader passed 1,340 checks. Root's 775 finite checks preserve the previous 289 and restore all fourteen complete original callback responses, binding 62 pages and twelve actual binary parts. No completed producer was restarted.

Next: cooperating mutations and actual caller binding, frame lifetime across callback/IRET, authentic same-transaction capture/plan/gate, physical execution and default integration. Existing full Linux gates, syscalls and source-family states remain unchanged.

Evidence: [row map](../validation/x86-owner-registration-lease-v1/checkpoint-246/row-map.json), [root result](../validation/x86-owner-registration-lease-v1/checkpoint-246/root-result.json), [replay guide](../validation/x86-owner-registration-lease-v1/checkpoint-246/REPLAY.md).

## Checkpoint 247 — Cooperating owner mutation source

The HIA f25 candidate preserves all twenty-five parent functions and coordinates the existing park, take/undo and owner-publication primitives with exact held-token checks. It implements explicit status 13 for no publication by this call after a successful park, and status 14 for failure after this call's owner publication. No generation rollback or automatic lease release is performed. Status 0 remains a sequence of observations, not a cross-address atomic snapshot.

Root's complete author and independent results match: 5,109 author checks, 14,710 shape checks and 6,151 independent checks. The fixture covers 314 cases, and independent probes cover 2,580 stable inputs and 572 interference schedules. The new closure remains within the existing four-frame and fuel budgets. HIA/native execution and whole-file ordinary VM compatibility are not claimed.

Actual/default caller connection, physical allocation ownership, stable frame lifetime, exclusion/cooperation of other writers and final IRET handoff remain open. Existing Linux gate, syscall and source-family states are unchanged.

Evidence: [row map](../validation/x86-owner-leased-mutation-v1/checkpoint-247/row-map.json), [root result](../validation/x86-owner-leased-mutation-v1/checkpoint-247/root-result.json), [replay guide](../validation/x86-owner-leased-mutation-v1/checkpoint-247/REPLAY.md).

## Checkpoint 248 — Concrete registration and held handoff

The isolated actual caller binds real R80/E8/triad/guarded stacks to f19, acquires exact epoch2 to3, selects the old-generation cell and physical frame, then calls f25. Nonzero results quarantine partial state. EOI status is separate, held token crosses RET, and the next callback refuses before further acquisition or owner read.

Root matched all1,550 author and3,638 independent checks. All63 inputs remain; three old EOI-model last_status fields are corrected and separate EOI fields added. Complete parent inversion and752 conditional BSS placements are checked. Assembly/default paths outside this isolated addition are preserved.

Terminal checks, pops and IRET still follow callback RET. Completion, lease release, physical lifetime, sustained scheduling and default adoption remain open. Kernel selectors are not user selectors. No execution or full Linux gate credit is claimed.

Evidence: [row map](../validation/x86-owner-lease-caller-v1/checkpoint-248/row-map.json), [root result](../validation/x86-owner-lease-caller-v1/checkpoint-248/root-result.json), [replay guide](../validation/x86-owner-lease-caller-v1/checkpoint-248/REPLAY.md).

## Checkpoint 249 — Deferred observer source closure

The six-span candidate adds a current-IRQ observer to the registered caller while preserving all BSS and the existing HIA link contract. Root completed the corrected 800-check author review and independent 1,175-check review, with complete canonical-result equality. The latter covers 307 finite cases (139 admit, 168 reject), both parity directions, held3 persistence, full-u64 generation boundaries, and permanent quarantine for every nonzero f25 status. The old odd-POP address table is retained as superseded; its replacement applies long-mode 16-byte alignment before the 160-byte capture. Source bytes and all other expected fields are unchanged.

This closes the isolated deferred-observer source/geometry review. Actual IRQ admission, successful IRET, ownership/lifetime authority, unrestricted scheduling, final release, reclamation and default adoption remain open. Global gates, syscall coverage and source-family coverage are unchanged. See `validation/x86-owner-lease-deferred-observer-v1/checkpoint-249/` for the full artifact map and root results.

## Checkpoint 250 — HIA f26 selected mutation source

All 26 parent functions and the exact two-span whole-source/31-span local inverses are retained. f26 has four public u64 inputs, validates the actual selected-cell address and carries its single captured selected frame through SSA to the successful return. Root whole-result equality passes for the author 8,001 checks (including static shape16,251) and independent21,427 checks. All380 finite inputs are covered:165 frame,215 zero;12 partial-zero and6 own-publication-before-zero paths retain permanent quarantine semantics. The conservative f26 closure is1,132 IR/183 blocks/four frames under unchanged limits.

This closes the isolated HIA selection/mutation source review. CMPXCHG write effects remain explicit even for equal values. Actual caller adoption is delivered separately. The old f2.start66-assignment exception is still outside this closure and remains a whole-unit source blocker. Native execution, cross-cell atomicity, lifecycle authority, real IRQ/IRET, default integration and all whole-Linux gates remain open. See `validation/x86-owner-selected-mutation-v1/checkpoint-250/`.

## Checkpoint 251 — Real source caller f26 composition

The seven exact edits replace the actual separated f4/read/f25 sequence with the four-argument HIA f26 call. The selected cell is diagnostic only; the actual returned frame is owned by the HIA result path. Root full-result equality passes for author1,747 and independent4,769 checks. All65 frozen inputs are independently composed (11RET/54quarantine);43 zero returns and all6 own-publication-before-zero cases permanently quarantine before EOI. There are324 additional own suffix cases, with8 external-contract examples explicitly separated. The corrected32 ISA addresses and all66,280 BSS bytes remain unchanged apart from the name-only last_result label.

This closes the isolated source caller composition. It adds no execution hook or default-route change. Real capture, successful IRET, physical lifetime, cross-address atomicity and safe final release/reclamation remain open; complete Linux gate/status fields remain unchanged. See `validation/x86-owner-selected-caller-v1/checkpoint-251/`.

## Checkpoint 252 — Complete-unit block bound repaired

The retained f2.start exception is removed by a single exact 258-byte insertion. Original assignments become two sequential blocks (12 and 54), with 12 exact typed values and 55 cross-block uses. Every original instruction, condition, call and effect remains in order, and all 26 other functions remain byte-identical. Root reproduced the full independent 14,496-check result including 13,897 type/SSA checks. The complete unit is within the existing 64-assignment/16-word structural limits; f2 adds one IR/block and f26's bound remains unchanged.

The source-structure blocker is closed for this isolated candidate. Actual compiler/VM/native execution, physical lifetime, default adoption and whole-Linux gates remain open. See `validation/x86-owner-block-split-v1/checkpoint-252/`.

## Checkpoint 253 — HIA current-frame predicate source

The new five-argument f27 retains the entire repaired parent and implements the original assembly data conditions after complete numeric geometry checks. Root full-result equality passes for author 13,595, separate shape 17,474 and independent 42,942 checks. The 438 full-byte inputs yield 64 ones, 374 zeros and 208 numeric zero-access refusals. All 32 corrected ISA addresses are retained. The new closure is 252 IR/49 blocks/two frames/at most 20 CAS observations; the whole unit retains the fixed 64-assignment/16-word limits.

This closes the predicate source migration, with actual caller wiring delivered separately. RMW accesses require RW mappings; field refusal can have an access prefix, and a retained interference witness defeats atomic-snapshot inference. Physical ownership/stability, real IRQ/IRET, release/reclamation, default adoption and whole-Linux gates remain open. See `validation/x86-native-owner-current-frame-v1/checkpoint-253/`.

## Checkpoint 254 — Actual current-frame caller migration

The actual 2,906-byte assembly comparison block is replaced by a 609-byte call sequence using the five concrete task/frame parameters. Only return1 proceeds. All surrounding source, BSS and f26/guard/EOI/RET behavior are retained by complete inverse and span checks; the new callback is 140 instructions and 11 labels. Root full-result equality passes for author 3,659 and independent 11,830 checks. All 209 conditional inputs are covered: 132 predicate refusals, 77 f26 calls, 43 f26 zeros and 23 hypothetical callback returns. All six published-before-zero paths still quarantine.

This closes the isolated frame-check source/caller migration. It adds no default or execution hook. Writable mapping, stable frame data, real IRQ/IRET and physical lifecycle still require runtime evidence; whole-Linux coverage remains unchanged. See `validation/x86-owner-current-frame-caller-v1/checkpoint-254/`.

## Checkpoint 255 — fault-control HIA source migration

Seven new candidate files move the default fatal path's four CR-read/push pairs into a guarded HIA helper, with an isolated assembly caller and a complete reversible single-span source edit. The active default files are retained. Exact-zero enters the original publisher; nonzero restores32 bytes and carries RAX into the unchanged fatal path. The original176-byte transport and208/256/512 publisher contract are preserved.

The root fully compared author10388, independent25580 and independent stack197 results once each. All457 complete finite tuples, every intermediate halfword image, all four64-bit control values and full-u64 diagnostic behavior are retained. The13 upstream Hepta implementation-source bodies were actual CREATE/full-GET copied with original repository and failed-read history preserved.

Conditional source stack peaks2128/2432/3984 satisfy the unchanged3x+4096 policy:16048<=16384, margin336. Executable integration remains open: actual f0 alias, helper/caller objects, complete native inventory, both loaded images and new-prefix machine-stack qualification. The locked generated candidate.hepta404 remains a recorded missing-artifact result. Original active IST1/mapping/exclusive/non-reentrant assumptions remain; ordinary body refusal is not zero private-stack access, and split stores are not an atomic qword or CR snapshot.

No HIA/VM/compiler/assembler/native/guest/H/runtime-producer run, default adoption or execution hook occurred. All whole-Linux coverage gates remain unchanged except the appended source-progress entry. Evidence: validation/disk-init-fault-controls-v1/checkpoint-255/{root-result.json,row-map.json,REPLAY.md}.
