# Kernel-TLS producer and normal SET CI at b40130b

The first dedicated [run 49400449882](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49400449882), [job 152048511855](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49400449882/job/152048511855), completed successfully for [b40130b28c552f72d8957ab654c136b874a9ab3c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b40130b28c552f72d8957ab654c136b874a9ab3c). The job ran from 2026-12-14 21:44:27 to 21:46:31 UTC. All preparation, fresh qualification, native build, normal PC/Q35 observation, source/artifact reread and upload steps completed successfully.

This directory preserves the exact original decoded API log, complete printed CI receipt, each phase's stdout JSON, Actions metadata, immutable source readback and scope. It introduces no implementation, test or workflow changes and performs no additional subject execution.

## Fresh producer qualification

The workflow safely materialized the previously qualified b610 compiler from the pinned archive and independently reproduced the unchanged original kernel comparison compiler. It then executed the new kernel-TLS qualifier.

| Result from this run | Observed value |
| --- | ---: |
| Identical new native compiler generations | 4 |
| Each compiler size | 928,263 bytes |
| Functions / blocks / operations | 144 / 2,023 / 10,579 |
| New producer input closure | 207 files: 44 project, 163 upstream |
| Producer manifest entries re-read | 1,567 |
| Preserved complete privileged objects | 37 |
| Preserved complete typed-buffer objects | 27 |
| Old-header comparisons | 35 |
| Source refusals | 23 |
| Fresh ordinary subjects / host calls | 27 / 745 |
| Selector-clear standalone objects compiled | 2 |
| Those two clear objects loaded or called in host | 0 |

All four compiler images have SHA-256 `ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea`. For all 35 old-header comparisons, the pinned b610 predecessor and new producer both refused with return code 2 and empty output; this is distinct from the original kernel compiler's accepted objects.

The historical b610 archive's 745 ordinary calls were not reexecuted or added to this new campaign. The original kernel compiler's separate qualification remains separately recorded. The two clear-operation objects were compiled, structurally checked and stack-analyzed without host loading or execution.

## Actual normal SET component

The new producer compiled the original SET source twice into identical complete objects. The two board runs used that original object, with no instruction rewriting or deliberate fault probes.

| Normal observation | Actual count |
| --- | ---: |
| PC and Q35 boots | 2 |
| Original privileged SET entries | 256 |
| APPLIED observations | 80 |
| Precommit refusals | 176 |
| FS / GS APPLIED observations | 40 / 40 |
| Selected zero / valid data-selector-16 success | 64 / 16 |
| Nonzero unselected selector preserved on success | 40 |
| Observed base changed / unchanged on success | 44 / 36 |
| Repeated successful calls using the same allocation | 32 |
| Refusals retaining an earlier APPLIED receipt | 176 |
| Nonzero results incorrectly treated as authorization | 0 |
| Hardware states compared | 512 |
| Complete root bytes / guard bytes compared | 114,688 / 65,536 |

The refusals comprise 80 shape, 64 stale-expectation, 16 base-limit and 16 option cases. They are normal returns over allocated buffers. The complete normal report retains the actual same-allocation histories. Source-admitted clear and WRMSR paths are not instruction-by-instruction execution traces.

The original object is 10,496 bytes, SHA-256 `5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a`. Its complete text is 9,387 bytes, SHA-256 `764f42edf457f43b72b23b9bebb084b1436fb5b1e499c41d85609b558af3ebd0`. The 352-byte contract-8/effect-62 metadata has SHA-256 `df480a8e63f7d47a5139e71a7a5495556f7ef0d2777c76bec8d48fba619a695b`.

The export stack bound is 4,920 bytes. Including original caller debt, the standalone reservation is 18,880 bytes and the full normal fixture reservation is 19,024 bytes. Both retain the fixed 65,536-byte limit and the original `3 * maximum + 4096` policy. Canonical, typed-buffer and TLS-specific stack checkers remain separately pinned.

## Source and output custody

The final recorder bound 1,085 source files: 68 project and 1,017 upstream inputs. Its fresh producer's 207-file closure is an exact subset. The full CI closure includes the original kernel bootstrap's complete declared source inventory and transitive imports; it was not clipped to the smaller producer count.

This evidence collector independently compared all 1,085 Git blob identities and file lengths against the immutable project and fixed-upstream trees. It additionally fetched all 68 project file bodies, totaling 1,922,412 bytes, and verified their lengths and SHA-256 values against the printed receipt. All current/saved identity pairs agree. The 1,017 upstream SHA-256 and saved-file rereads are observations from the successful CI recorder; their full bodies were not separately downloaded by this collector.

The recorder reports 8,583 output-file rereads. Complete retained phase inventories are embedded in the receipt: 7 seed-preparation files, 2,491 original-kernel bootstrap files, 1,569 fresh producer files, 42 SET native files, 56 SET normal files and 6 environment files. The remaining rereads cover the recorder's source snapshots and command evidence. The final recorder itself adds zero compiler invocations, subject calls or guest boots.

Relative to main `99ca32e030140534c606565167b9124070cff272`, the measured 68-file project closure contains 52 identical existing blobs and 16 new paths, with no changed existing source. `main99ca-source-closure.json` records each path and blob. This is a closure audit, not a merge or a runtime promotion; associated authoring documents and evidence may be selected separately.

## Immutable log, receipt and artifact

- Raw decoded job log: 2,454,091 bytes, SHA-256 `7d2061b31a8920a222692ef147061d1e7914a37237e513cfe990c113a4e5fb05`.
- Complete extracted receipt, preserving its JSON text plus one newline: 2,293,651 bytes, SHA-256 `16a815a0fa01f5d8c2de579291acef27735bba8e2583ac08ad7a142bcb428a7c`.
- Receipt BEGIN / JSON / END lines in the raw log: 1560 / 1561 / 1562.
- Artifact [16812748475](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/16812748475): 22,519,542 bytes, API/upload-log SHA-256 `3d3055e688ead736a0468955b0866e6a642d4246010f8a88994c49935ea1857f`.

The native, normal and producer report identities are respectively:

| Report | Bytes | SHA-256 |
| --- | ---: | --- |
| SET native | 34,938 | `e0e3c206d8e1509c9b0a4fd0d7513f424e37fe1272bdd1ef959e59425dc39966` |
| SET normal | 518,589 | `6a647e0121746d9cb837091dba36d20dd68b3f10022c73687b4a7e7e1fd11be2` |
| New producer | 287,266 | `2043848680b2df2c52ffba0143242e0ee99af7a3ea14db54527b24afb3787358` |

The artifact API agrees with the original upload log. This collector did not download the ZIP or independently rehash its members. Report/member identities above remain attributable to the successful original recorder; the source-body rereads described above are separate checks.

## Qualification boundary

This is a fresh independent CI qualification of the new producer and the bounded normal SET component. It supports the observed selector-zero and valid data-selector-16 cases under the fixture's explicit CPL0 and GS-domain assumptions. It does not establish arbitrary selector handling, asynchronous atomicity, task or incarnation authority, scheduler integration, fault recovery, trusted production callers, real-hardware qualification or complete Linux SET semantics.

Default syscall 158 remains unintegrated, `runtime_qualified=false`, `full_hia_rewrite_complete=false` and `full_linux_acceptance=HOLD`. Earlier local b482 qualification and both actual producer failures remain separate evidence under their original sources. No historical result is relabeled as this CI run. No refs were moved or subjects executed during evidence collection.
