# Conditional source decomposition of the brk MLOCK entry

This inactive HIA candidate changes the private implementation of `native_disk_init_brk_mlock_syscall` while retaining its public ABI and all seven original exports. It adds 23 private functions. Candidate native compilation, execution and measured stack results remain pending.

## Exact predecessor and scope

The source predecessor is `src/disk_init_brk_mlock_vm_frame.hepta`, Git `7d84d40df49ba7067f5f4db8f2bf6dc773c30376`. Its author is `b3c89b8da4515840d2603845d08db97ca0072823`. Native object `8266b3a44dd08f951439cd946f173add61cf01cd` and static report `3910fb0d304314ce1be14ae6a7492ad0ea32de63` supply the historical allocation observations.

Only the last, 45-block HIA entry is decomposed. The other 91 complete function bodies, profile line, public export order, 11 imports, 18 HIAVMW01 metadata records and 19 external call sites retain their original source identities or signatures. A future candidate object would explicitly replace the old VM object. Co-linking both objects under the same public symbols is forbidden. Active boot, callback, assembly and runtime selection remain unchanged.

## Transformation and retained order

A least fixed-point use analysis removes 51 internal block parameters. Each has zero direct instruction, condition or return uses; every outgoing use supplies another dead block parameter. The proof enumerates all names and forwarding edges. Removing these dead descriptor/scalar copies does not reduce the public five-machine-word entry or its caller contract: the complete 192-byte policy and 65,600-byte mutable system roots, disjointness from each other and the live stack, stable exclusive MM lifetime, and genuine same-task policy/credential provenance are still required.

Twenty-two complete block bodies each produce a single scalar live-out. Each is moved verbatim into a one-block helper. A further helper contains exactly the 12 pure scalar span-predicate statements. A replacement returns the same typed value to the same original branch or return. No context read, context write, status encoding, return truncation, provider substitute or external terminal is added. All original 43 derived borrows and 43 loan ends remain local to the corresponding block. The scalar span helper receives three u64 values while the original local context loan remains live; it neither receives nor accesses that view.

Expanding the actual helper bodies and restoring the proven parameter projections recovers the complete 44,718-byte old entry. This retains raw DATA/minimum admission, configuration/ownership guards, receipt/plan writes, full-u64 plan success, growth-only MLOCK admission, allocation/release, staged reconciliation, original zero/publication calls and final commit in their original order. `ac_owner_live` and `ac_owner_stage` stay direct calls from the decomposed entry. Full-u64 return expressions and private failure statuses retain their original bytes.

## Original profile limits

Every new helper uses at most five machine words and returns one precisely typed bool or u64. Declared effects contain all original callee effects. The module has 115 definitions and 11 imports; counting both gives 126 names within the original 128 capacity. The entry contains 238 distinct SSA names within the original 2,048 limit. The original compiler, VM terminal allowlist, range/loan rules, toolchain locks and validators are unchanged.

## Conditional allocation calculation

The generator is fixed to `TrillionniumFoundation/Hepta@f33d8da316de8fdf27b504371f1a5310997ff548`, path `tools/generate_hia_selfhost.py`, and is read from the byte-identical archive copy `validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py`. Its formula is `(maximum_value_id + 2) * 16 + 576`. With N distinct consecutive SSA names and saved RBP, the predicted own debt is `(N + 1) * 16 + 584`. The old 486-name entry reproduces its observed 8,376 bytes; the new 238-name entry predicts 4,408. The computations below are source-allocation estimates, with zero compiler or Analyzer executions.

| Path | Incoming CALL included | 3x + 4096 policy |
|---|---:|---:|
| Original ownership witness | 24,128 | 76,480 |
| Candidate ownership witness, conditional | 20,160 | 64,576 |
| Candidate full root with all old child objects, conditional | 23,376 | 74,224 |

The complete baseline prediction still exceeds the existing 65,536-byte boot policy. Its maximum passes through the proposal helper and unchanged `bc_transition`/anonymous-map chain. The proof accounts for every helper, each CALL return address and all old child bounds. For a separately qualified anonymous-map replacement, the proposal chain would stop exceeding the ownership witness only if the actual `bc_transition` bound were at most 14,376. This candidate supplies no changed anonymous-map object.

| Private helper | Argument words | Own bytes, predicted | Transitive bytes, old children |
|---|---:|---:|---:|
| `bms_mw_cfg_start` | 2 | 664 | 664 |
| `bms_mw_cfg_transport` | 1 | 744 | 744 |
| `bms_bm_cfg_start` | 2 | 936 | 936 |
| `bms_bm_cfg_configuration` | 2 | 696 | 7480 |
| `bms_bm_cfg_state` | 2 | 792 | 9304 |
| `bms_bm_cfg_table` | 2 | 680 | 4120 |
| `bms_bm_cfg_phase` | 2 | 728 | 2456 |
| `bms_bm_cfg_number` | 2 | 728 | 2456 |
| `bms_bm_cfg_plan` | 2 | 728 | 9496 |
| `bms_bm_cfg_byte_done` | 4 | 792 | 3544 |
| `bms_bm_cfg_epoch` | 2 | 760 | 3176 |
| `bms_bm_cfg_prepare` | 2 | 680 | 9800 |
| `bms_bm_cfg_proposal` | 5 | 1224 | 18824 |
| `bms_bm_cfg_count` | 3 | 712 | 14168 |
| `bms_bm_cfg_packet` | 4 | 1144 | 12216 |
| `bms_bm_cfg_publish` | 2 | 712 | 14488 |
| `bms_bm_cfg_commit` | 3 | 792 | 4664 |
| `bms_bm_cfg_internal` | 2 | 696 | 4152 |
| `bms_bm_cfg_nomem` | 2 | 696 | 4152 |
| `bms_bm_cfg_overflow` | 2 | 696 | 4152 |
| `bms_bm_growth_select` | 2 | 728 | 1736 |
| `bms_bm_mlock_refused` | 2 | 696 | 4152 |
| `bms_span_valid` | 3 | 840 | 840 |

The 120-byte wrapper debt, additional CALL bytes and child bounds are explicit hypotheses from the exact old report. Fresh original-compiler objects, complete text/metadata/relocation binding and the unchanged Analyzer must confirm the new graph. Budgets remain 65,536 for boot and 262,144 for syscall. Actual assembly caller debt, interrupts/exceptions, architectural return, whole-runtime safety and Linux acceptance remain separate obligations.

## Source author and delivery state

The author reads the exact 11 inputs in `compatibility/disk-init-brk-mlock-stack-inputs.json`, performs only source/data transformations, and emits HIA, ABI, proof, this document and that catalogue. `--check` requires exact existing output bytes. The author verifies final input and output rereads; write failure cleanup removes only an unverified file newly created by the same invocation.

```sh
python3 -I tools/author_disk_init_brk_mlock_stack_vm_frame.py --input-root INPUTS --output-root FRESH_OUTPUT --receipt FRESH_RECEIPT.json
```

This source delivery was constructed and inspected as text/data while the executor was unavailable. The accompanying source-construction receipt records the actual generic JavaScript transformation, inverse and typed fixed-range checks. Python AST parsing and author write/check are still pending. HIA interpretation, native compilation, linking, library loading, provider/subject execution, guest execution and candidate native stack analysis were not performed. Existing frozen source, original objects and earlier reports retain their historical identities.
