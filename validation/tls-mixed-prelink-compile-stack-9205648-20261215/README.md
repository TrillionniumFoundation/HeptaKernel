# Ordinary TLS mixed-prelink verifier: compilation and fixed-stack PASS

This directory preserves the complete actual result of [run 49438258289](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49438258289), [job 152180744133](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49438258289/job/152180744133), at source `920564800aa9fd1f49fb185d8217bd2e1b785282`, tree `845afec3b0d5d5ef47d9b803ffe81c98b51282b3`. Every compile-only workflow step succeeded. This is an ordinary verifier compilation and static stack result; it does not execute the verifier's admission campaign or any provider/guest.

## Observed compiler and stack results

The unchanged original Core bootstrap reproduced the 673,903-byte compiler, SHA256 `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`. Two actual authoring passes produced identical HIA and reports, followed by two actual empty-PATH compiles producing identical original object bytes. The support then checked the original object, performed a sealed shared link, verified exact full text and re-read the compiled result before printing the receipt.

| Observed quantity | Actual result | Unchanged limit |
| --- | ---: | ---: |
| HIA functions | 88 | 128 |
| HIA blocks | 1,218 | 1,536 |
| HIA instructions | 4,592 | 8,192 |
| Maximum block parameters | 11 | 16 |
| Maximum blocks in one function | 45 | 256 |
| Maximum SSA names in one function | 422 | 2,048 |
| Canonical native functions, including public wrapper | 89 | Complete reachable graph |
| Transitive entry bound C | 19,752 bytes | Original formula below |
| Required bytes | 63,376 | 65,536 |

The exact unchanged calculation is `3 * (8 + 19752) + 4096 = 63376`, leaving 2,160 bytes after the required reserve/multiple. The original canonical checker has SHA256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`; its original policy, 8-byte incoming return, 3-times capacity multiplier and 4,096-byte reserve were not modified. All 49,414 instructions were decoded as inert object data. The complete 89-function proof and exact address/edge critical path are retained. No private function names are invented from absent ELF symbols.

## Exact source and output custody

The actual HIA is 255,545 bytes, SHA256 `8aa8a80632d4b432a69f3d8136d265b8f41d7252b5fe51e402297bc2ecf1f39f`. Its complete original printed bytes are retained as `original-authored-source.hepta.txt` and checked against the receipt.

The original object is 326,760 bytes, SHA256 `c256bcf3e61e7c332812ea1fc57c648ae9d5694abccd44fc9f91e8effb9d214e`. Complete `.text` is 326,184 bytes, SHA256 `c6c8f5b6f0c4008140e98c4c309734c4b517a0b0f32128c78154557f74f26b25`. The statically linked shared file is 336,680 bytes, SHA256 `41e9fe1bca306bb8bd332a1a1ea3e1e07e70317b1bdbb98f7fe4bd7c41af4763`. It was never loaded or called. Original objects and shared bytes remain in the retained Actions artifact.

All sixteen project inputs were independently fetched from the exact successful commit and compared byte-for-byte through their recorded size/SHA256 and Git blob identity. The CI also re-read all 1,456 materialized upstream inputs at fixed `f33d8da316de8fdf27b504371f1a5310997ff548` with a clean checkout before/after. This collector separately checked every upstream path, Git mode and size against that commit's complete tree; upstream SHA256 values in the evidence remain CI-reported rather than independently rehashed from 1,456 separate API file downloads.

The full compiled receipt retains the 45 gate artifact identities, complete source/tool checks and the original Core bootstrap identity. The successful job's full API log is 1,033,203 bytes, SHA256 `12162ac6bc8a1cdd1dad94a3878714caf465a6d1125199ae5439e9876f7eac00`; its exact printed compiled receipt is 445,911 bytes, SHA256 `a2eb295ddeb86739fe5802e46f09ff6ceb979509784950d6c95738f4fa7e5c5b`. The extracted HIA and receipt remove only timestamp prefixes.

[Artifact 16833115334](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49438258289/artifacts/16833115334) contains the original Core, both authoring outputs, both compiler stdout objects, gate object/shared file, original command stdout/stderr and source snapshots. The upload action reported 88 files. The API and upload log agree on 2,435,832 ZIP bytes and SHA256 `9e319adec1c5cee1672adcba66defc0c2c45e00ad39d9dfc49fb7cfbf625c122`. This collector has not independently downloaded that outer ZIP; that limitation is explicit.

## What remains pending

The original 936 `compare.ne` type failure and its exact read-only stderr diagnostic remain separate historical evidence. The private geometry result correction has now passed actual authoring and compilation, and the overlapping-frame changes have now passed the original stack budget. Neither earlier failure is erased or renamed.

The two-positive/29-refusal ordinary admission campaign has not run in this job: actual gate-function calls, provider calls and guest boots are all zero. Seven-object mixed admission, complete-image boot/fault/syscall/IRQ proofs, physical task authority, nonzero-GS normal execution, default syscall 158, the original integrated runtime matrix and full Linux acceptance cannot inherit this compile-only PASS. Runtime and full-Linux status remain HOLD.

Evidence collection used read-only GitHub API and in-memory text/JSON comparison. It introduced no new author/compiler/subject execution and moved no refs. No production source, test, workflow, compiler limit or stack budget is changed by this evidence commit.
