# Runtime98 CI job budget: 180 to 360 minutes

This candidate changes only the full runtime job's `timeout-minutes` in [native-ext2-vfs-syscall.yml](../../.github/workflows/native-ext2-vfs-syscall.yml), on source base `8e6a821b010d1954c0554dfd10cea13a91554f8d`. Reversing that one line restores the entire previous workflow byte-for-byte. The other two files are this explanation and the machine-readable timing evidence.

## Observed reason

Original source `714ab7997fd5f64596843139509744251c3f663d`, [run 49342542518](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49342542518), [job 151841497165](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49342542518/job/151841497165), completed with API conclusion **cancelled**. Aggregate step29 was cancelled 180 minutes and one second after job start. This timing is consistent with the configured 180-minute budget. The raw job-log endpoint still returned Azure `BlobNotFound` 404 at 20:33:14 UTC on 2026-12-14, so the exact runner diagnostic, last completed target and any earlier assertion remain unknown. The exact jobs API response is embedded in [timing.json](timing.json); the earlier full metadata checkpoint is `b24e734eaee34550aee89fcc5b8844bb1a423008`.

| Observed phase | Elapsed |
| --- | ---: |
| Setup, source checkout, environment and early preflight | 1m02s |
| Released compilers and early standalone coordinators | 3m24s |
| Full runtime build and fixed stack proofs | 16m44s |
| Component, disk, bridge and Linux-reference gates before the matrix | 3m57s |
| 97-target aggregate before cancellation | 154m54s; incomplete |
| Post-cancellation upload/grace until the job conclusion | 5m00s |

Steps1–28 are reported successful. PIO step30 and the final coordinated receipt step31 were skipped. No count of completed aggregate targets or forecast of remaining runtime is inferred from these step timestamps. The saved API's upload step remained `in_progress` even though its job was completed; artifact existence does not rewrite that step state.

## Exact scope

The job budget becomes **360 minutes**, the documented default job timeout and the current GitHub-hosted execution ceiling. See [workflow timeout syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idtimeout-minutes) and [Actions limits](https://docs.github.com/en/actions/reference/limits), checked on 2026-12-14. The extra job time allows the retained campaign and its artifact upload more time; it does not guarantee that either will finish.

All **97 targets**, their order, `make -j2` scheduling, all **23 cache controls**, individual test timeouts, commands, assertions, fixed stack budgets, PIO, final receipt and upload remain unchanged. The existing `cancel-in-progress: false` also remains unchanged. No other workflow is edited. No currently running job was cancelled, no manual rerun was requested, and no ref was moved by this candidate.

This is an **execution-budget correction**, not a successful runtime result. The candidate has not executed a native subject or guest. Runtime98 qualification remains pending and full Linux acceptance remains **HOLD**.
