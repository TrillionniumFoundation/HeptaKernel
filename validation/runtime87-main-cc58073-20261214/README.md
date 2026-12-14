# Main runtime87: complete CI revalidation at cc58073

The exact main-branch source `cc58073ab279f8ad483cfa2938867a76d5f2f04d` completed its entire native ext2/runtime workflow successfully. This is fresh evidence for that source, separate from the historical runtime87 candidate qualification and from the unqualified runtime98 candidate.

- [Run 49316327973](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316327973), attempt 1, completed/success.
- [Job 151747229527](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316327973/job/151747229527): **2026-12-14 15:15:28–17:19:23 UTC**.
- Source tree: `f2a90319d731170377ae0cb2114de5dd973b5b97`.
- The workflow's **71 distinct runtime make targets completed**, followed by the positional-provider campaign and the final coordinated receipt.
- No runtime98 source, candidate result or object count is adopted by this revalidation.

## Final original receipt

At **17:16:16.6112274 UTC**, log line 2459 emitted the sole
`heptakernel.coordinated-runtime-ci-receipt.v1` observation with status
`OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX`. The exact one-line JSON plus newline is retained in `ci-receipt.json`: **1,480 bytes**, SHA-256
`0a365cc546722dc5f66e0b2d454a9cb75107360615ab1e6292e1754c3dd08992`.

| Bound property | Observed value |
|---|---|
| Source commit | `cc58073ab279f8ad483cfa2938867a76d5f2f04d` |
| Linked runtime native objects | 87 |
| Preserved predecessor objects | 86 |
| Preserved VM dependency objects | 64 |
| Source inputs reported by CI | 406 |
| Boot stack requirement | **65,056 ≤ 65,536 bytes**, multiplier 3 and reserve 4,096 |
| Original image size | 2,428,000 bytes |
| Image SHA-256 | `d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f` |
| Build-report SHA-256 | `487ac7b254ebd374b06f760f1ff611d3739e11a83be10115ff0a80a502ce049b` |

The workflow rereads the complete image bytes and checks the hash before writing this receipt. The original build report deliberately remains `status=BUILT` and `runtime_qualified=false`; the completed workflow and its bounded test matrix are the execution evidence. This directory does not edit that producer report or turn the object count into Linux implementation coverage.

The receipt separately preserves the original host/binding results: paging-start 201 coordinator calls plus 17 compiled controls, 96 observed controlled imports, 83 admitted provider calls and 62 static binding controls; anon-start 107 coordinator calls, 16 compiled controls, 96 controlled imports and 71 static binding controls. The host subcampaigns report zero guests and zero privileged provider execution. Their counts are not added again merely because the final receipt repeats them.

## Complete matrix and follow-up

`matrix-targets.json` retains the exact 71 unique target names, their workflow order, the workflow blob/hash and the successful aggregate step. The step used the source's original complete make command. The later positional-provider step also completed: **9,762 calls**, **129,334,438 complete root bytes compared**, at log line 2406. The final receipt followed both stages.

The full decoded job log contains **140 complete JSON observations**, preserved with exact JSON strings, timestamps and line numbers in `json-observations.json`. This includes the actual guest, ordinary-host, reference and static-proof results. Each retains its own scope; repeated summaries are not counted as new executions.

A separate API snapshot finds **44 workflow runs at this same source, all completed/success**. `source-run-status.json` records their IDs and URLs. That is a run-metadata observation: this directory independently reads the complete ext2 job log only, and does not claim to have replayed all 44 workflows' archives.

## Original log and artifact identity

The complete original job log is **281,451 UTF-8 bytes**, SHA-256
`6bf77ca0612d4b6d97e7756c1a30192522371d8e8b0eadd145b0449c36baeff2`.

The API metadata agrees with the original uploader log for both finalized artifacts:

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| [16787937049: complete native runtime evidence](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316327973/artifacts/16787937049) | 873,646,483 | `34a9af01439aabd30faea6cf125c67dde071864bf5efe6e9188ea59903acf16d` |
| [16767653814: qualified QEMU](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316327973/artifacts/16767653814) | 24,524,722 | `8113acd153fed4d0a2181ea5c3c0c762f8f43f685b7def851d54a2895b40d6f2` |

This evidence preparation did not download or execute archive members. Artifact identities are bound to GitHub API metadata and the original upload log; the 406-file input count is the original CI receipt's observation, not a separately extracted archive inventory. The final receipt's raw JSON is preserved verbatim rather than reconstructed from parsed values.

Only log, JSON and Markdown evidence is added. Evidence preparation performs zero new native/guest executions and makes no source, workflow, compiler-lock or ref changes.

**The bounded main runtime87 matrix is revalidated at cc58073. Full HIA rewrite completion remains false and full Linux acceptance remains HOLD.**
