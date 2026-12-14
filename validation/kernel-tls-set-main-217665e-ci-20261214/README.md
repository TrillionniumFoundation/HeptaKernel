# Main 217665e: fresh kernel-TLS SET CI qualification

[Run 49403351899](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49403351899), [job 152058875423](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49403351899/job/152058875423), completed successfully for main source [217665e0a358ca3ce822e6ff31ed51f616a153bf](https://github.com/TrillionniumFoundation/HeptaKernel/commit/217665e0a358ca3ce822e6ff31ed51f616a153bf). The job actually ran from 2026-12-14 22:05:48 through 22:07:38 UTC, 110 seconds. Its earlier queued state is not counted as execution.

All steps passed: exact archive preparation, reproduction of the original released kernel comparison compiler, fresh four-generation kernel-TLS qualification, two identical SET compilations, normal PC/Q35 observation, complete recorder readback and artifact upload. This directory retains the original decoded API log and complete printed receipt. No source, test, workflow or refs are changed by evidence collection.

## Actual new results

The new kernel-TLS producer again produced four identical 928,263-byte compilers with SHA-256 `ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea`; the authored shape remains 144 functions, 2,023 blocks and 10,579 operations. It preserved 37 original privileged objects and 27 original typed-buffer objects, checked all 35 legacy-header comparisons, rejected all 23 source cases and executed 745 fresh ordinary calls across 27 subjects. The two selector-clear objects remained compile/static-only and were not loaded or called in the host.

The SET compiler produced the original 10,496-byte object twice, SHA-256 `5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a`. Its complete text and 352-byte contract-8/effect-62 metadata match the preceding component CI exactly.

| Normal component observation in this run | Result |
| --- | ---: |
| PC / Q35 guest boots | 2 total |
| Original SET entries | 256 |
| APPLIED / precommit refusals | 80 / 176 |
| FS / GS success | 40 / 40 |
| Selected zero / valid data-selector-16 success | 64 / 16 |
| Nonzero unselected selector preserved on success | 40 |
| Observed base changed / unchanged on success | 44 / 36 |
| Repeated successful calls on the same allocation | 32 |
| Refusals preserving an earlier APPLIED receipt | 176 |
| Nonzero returns treated as authorization | 0 |
| Hardware states / full payload bytes / guard bytes compared | 512 / 114,688 / 65,536 |

The 176 normal refusals comprise 80 shape, 64 stale-expectation, 16 base-limit and 16 option cases. They use allocated buffers. SET host-subject and host-privileged calls remain zero. The final recorder adds zero compiler invocations, subject calls or guest boots. Historical seed calls are not added to this fresh campaign.

The export stack bound remains 4,920 bytes. Standalone required stack is 18,880 bytes; the full normal fixture requires 19,024 bytes. Both retain the fixed 65,536-byte reservation and unchanged `3 * maximum + 4096` rule. This qualification covers the explicit normal fixture, not arbitrary task authority, asynchronous atomicity, interruption, recovery or general Linux TLS behavior.

## Full receipt comparison and source custody

The current recorder re-read 1,085 source files (68 project and 1,017 fixed upstream), including the exact 207-file producer closure. All 1,085 source rows are byte-for-byte identical as JSON data to the preceding b401 receipt. This collector independently matched every Git blob and file length to the current immutable project/upstream trees. All 68 project blobs are the same content addresses separately fetched and SHA-256 checked for b401; their file bodies were not redundantly downloaded here.

The recursive comparison retains all 68 changed receipt leaves in `receipt-comparison.json`:

- 3 current project source/commit/tree identity leaves.
- 1 source-environment file hash and 4 Git-command output hashes.
- 1 collection-manifest hash.
- 56 ancillary original-kernel bootstrap log/report identity or length leaves, plus 3 references to the original-kernel reports.

The complete fresh kernel-TLS producer inventory (1,569 files), SET native inventory (42), SET normal inventory (56) and seed preparation inventory (7) are exactly equal between the receipts. Producer, native and normal report hashes, all objects and metadata, all source rows, normal counts, complete stack results and the original released kernel compiler product bindings are unchanged.

The original-kernel ancillary log/report bodies were not extracted from the two ZIPs by this collector, so no internal cause for those byte differences is asserted. Their new identities are retained exactly. The current workflow independently passed the original released binding. This comparison does not transfer any historical execution credit.

## Exact evidence identities

- Original decoded API log: 2,453,670 bytes, SHA-256 `77ef217bad4a99cf52387d7e11c3ec299c41e56d7324dd690f3ccb286c1fd7bc`.
- Full extracted receipt plus one newline: 2,293,651 bytes, SHA-256 `b592a0ec7339a28ef8ce929f7cd296404d3985d23b4fa358f46c41807b4279c9`.
- Receipt BEGIN / JSON / END raw log lines: 1558 / 1559 / 1560.
- Artifact [16814788636](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/16814788636): 22,519,548 bytes, API/upload-log SHA-256 `a0b2e2820a40d3fa78a74a9a9d7e02f9175cee80af43974eefe2903b41d98429`.

The API artifact identity agrees with the original upload log. This collector did not download or independently rehash the ZIP/members. The full CI receipt, which records 8,583 output-file rereads and all phase inventories, remains the source for those report/member identities.

The unchanged producer, native and normal report SHA-256 values are respectively `2043848680b2df2c52ffba0143242e0ee99af7a3ea14db54527b24afb3787358`, `e0e3c206d8e1509c9b0a4fd0d7513f424e37fe1272bdd1ef959e59425dc39966` and `6a647e0121746d9cb837091dba36d20dd68b3f10022c73687b4a7e7e1fd11be2`.

This fresh success belongs to main 217665e and its exact run/job. The prior [b401 run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49400449882), its [7c39982 evidence](https://github.com/TrillionniumFoundation/HeptaKernel/commit/7c39982b82a17153a97646446b4cc223a4c74e6f), earlier local qualification and original failures remain independently attributed.

Default syscall 158 remains unintegrated; `runtime_qualified=false`, `full_hia_rewrite_complete=false` and `full_linux_acceptance=HOLD` remain explicit. No complete runtime98 or general task-lifecycle qualification follows from this result. Evidence collection performed zero native/host/guest subject calls and moved no refs.
