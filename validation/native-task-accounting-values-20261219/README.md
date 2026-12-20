# Native CPU accounting and adjusted resource snapshot qualification

Both standalone components passed their complete native host campaigns and independent saved replay. There are **532 nonduplicate external subject entries: 323 CPU adjustments and 209 adjusted snapshots**. Replay and archive verification add zero subject entries. Original HIA algorithms, ABI declarations, author generators, Python oracles, compiler locks and the 65536-byte stack capacity remain unchanged.

## Source and execution identities

The published source candidate is `db659e48db5a2c0fa58dda8a3274f36ee6c999fb`, tree `176c034f4ee3e89f9d2480b1875b2aff2abb4ee1`, parent `1692b99bf6b400cccc3d1ba03cb3d7d5242b5239`. Execution used the original base plus the exact r1/r2 frozen manifests. All 94 current source bytes were compared with the candidate's exact Git blobs after execution; that binding is retained in `source-candidate-binding.json`. This does not retrospectively label the running worktree as a clean candidate checkout.

The local interpreter was Python 3.13.5, `/usr/bin/python3.13`, SHA-256 `889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9`. These are local component results. The original Python 3.12 GitHub workflow is a separate qualification. Its branch activation is staged in a later child; all original commands, compiler locks, timeouts and campaign sizes remain byte identical. The original execution workspace and its workflow file remain frozen.

The original qualified compilers were freshly validated and remained unchanged before and after execution:

- Core: `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
- Disjoint rebuilt compiler: `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.

## Actual host results

| Component | External entries | Successes | Refusals | Same-allocation history transitions | Complete journal records |
|---|---:|---:|---:|---:|---:|
| `task_cputime_values` | 323 | 297 | 26 | 128 in 8 histories | 1292 |
| `task_rusage_adjusted_snapshot` | 209 | 153 | 56 | 96 in 8 histories | 836 |

CPU accounting covers 90 quotient boundaries and 64 randomized wide-product cases. It uses 729 live guarded allocations and 969 root uses, including 240 reused uses. Every complete input, mutable previous-value root and result root is checked before and after the native return. There are 646 entry source checks. Result dispositions are 10 precise, 20 retained, 267 updated and 26 refused.

Adjusted snapshot covers 48 randomized compositions, 459 live guarded allocations and 627 root uses, including 168 reused uses. The complete 536-byte work root is compared, including its 368 private bytes, together with full before/after payloads and 64-byte guards on both sides. Its 56 refusals split into 23 CPU refusals, 21 normalization refusals and 12 shape refusals. There are 418 entry source checks. Both final counters are DONE, with attempts, returns, raw records and verified records equal to the complete planned campaign.

The original independent Python oracles generate expectations without overwriting the actual live roots. Each invocation journals ATTEMPT, RETURN, RAW and VERIFIED phases. Both original `--verify-only` saved replay commands passed without loading or calling the subject. CPU replay was also rerun in r2 with zero new CPU calls; the original 323 entries are counted once. Provider calls inside an adjusted snapshot are part of that entry's native call graph and receive no separate external-entry credit.

## Complete objects, ABI and stack bounds

CPU retains its complete one-object, one-record, one-export graph with no external relocation and 352 ABI bytes. Adjusted snapshot freshly compiles its original caller and both complete providers: three objects, eight ABI records, three declared relocations and all five exports, including the uncalled merge export. The complete ABI section is 2656 bytes. Every original compiler/prelink gate and complete text binding remains required; no object or metadata section is sliced.

| Export | Native graph bound C | Required `3 * (C + 8) + 4096` |
|---|---:|---:|
| `native_task_cputime_adjust_values` | 4344 | 17152 |
| `native_task_rusage_adjusted_snapshot` | 6456 | 23488 |
| `native_task_rusage_merge` | 4376 | 17248 |
| `native_task_rusage_normalize_sample` | 3192 | 13696 |
| `native_task_rusage_snapshot` | 4008 | 16144 |

All five complete export graphs satisfy the original 65536-byte capacity. The original 27 arithmetic decode controls retain their five accepts and 22 rejects. They add no subject executions.

## Preserved first failure and exact correction

The first attempt passed CPU compilation, all 323 CPU entries and CPU saved replay, then failed the new snapshot builder's imported-ABI assertion before any snapshot subject call. The builder incorrectly expected `calls=0` on three imports. Actual original-profile records require one call each; the exported record remains zero. The original caller object and full metadata were retained.

The r2 correction changes only those three expected import fields from zero to one. It does not change HIA source, provider objects, ABI files, the oracle or any stack limit. The fresh complete snapshot build and original 209-entry host campaign then passed. r1's full stderr, command receipts, raw objects and FAIL terminal report are archived; the failed attempt is not replaced. CPU was not rerun because its entire 77-file closure and current source fingerprints remained equal after the snapshot-only correction.

## Evidence and limits

The direct host, native and terminal reports are provided beside this document. `summary.json` binds their complete identities. The 5,180,819-byte compressed evidence stream is split into ten consecutive parts, each at most 512 KiB, with full SHA-256 `94ceed0337a633b967e7dba3e5c2e75e46b5241cbd585f32283f65f21b299f15`. It retains 1349 complete members: all successful and failed output directories, compilation/gate objects and reports, guarded raw observations, journals, source snapshots, source freezes, drivers, producer receipts and publication identity. The complete uncompressed payload is 31,083,599 bytes.

Run `python3 -B verify_archive.py` from any directory to verify each part, reassemble the exact compressed stream in memory, read every member, check the 94 source Git blobs, and recheck terminal report/counter identities. It performs no extraction, native load, Linux call or guest execution. Archive verification is distinct from the original host saved replay, which already passed during execution.

These results qualify ordinary standalone component behavior. They do not claim real scheduler samples, actual `wait4`/`getrusage`, concurrent task locking, protected-pointer behavior, fault rollback, or integration into the default kernel syscall route. Kernel runtime and full Linux acceptance remain HOLD.
