# Completed original runtime101 continuation — 2026-12-22

The preserved 101-object build now has a complete `BUILT` report. The independent continuation executed the original linked-image proof, callback proof, remaining report construction, artifact manifest, and two complete original `verify_runtime` calls. Both final verifications ran in separate Python processes and returned zero before atomic publication.

The original execution history remains explicit: its monitor failed with ENOSPC and exited 120; the original builder child's exit status is unknown. A later continuation prefix failed with SIGSEGV. The diagnostic correction and that failed attempt are retained in the earlier `runtime101-fatal-only-diagnostics-20261222` evidence. The successful continuation has its own result and stage receipts. No historical failure was rewritten.

## Actual completed stages

| Original stage | Worker PID | Seconds | Exit |
| --- | ---: | ---: | ---: |
| Linked native-image binding | 7 | 668.818 | 0 |
| Callback stack proof | 198 | 42.356 | 0 |
| Remaining report construction from original AST statements | 202 | 81.019 | 0 |
| Complete `verify_runtime`, first pass | 209 | 647.154 | 0 |
| Artifact manifest | 402 | 50.055 | 0 |
| Complete `verify_runtime`, second pass | 403 | 564.549 | 0 |

All original verification assertions remain in force. The continuation adds zero compiler, linker, objcopy, native-subject and guest executions. It checks the actual artifacts produced before the monitor failure. The committed successful verification count is two; the exact count across all historical attempts remains unknown.

The final report is 15,119,929 bytes, SHA256 `2733d58b792fd5a954003598e3afeda8899317af52b2d23b5a8ccbcf3272ca0e`. It binds the frozen 554-source cohort and 101 native objects. The published bytes and mode match the twice-verified candidate. `continuation-result.json` records `CONTINUED_AND_VERIFIED`; its publication protocol records `RECOVERED_VERIFIED`.

## Retained evidence and independent review

`evidence.tar.xz` contains 128 payload files and their manifest, covering the four completed recovery stages, four independent workers, 50 expression checkpoints, control snapshots, final report, atomic-publication records, monitoring and metadata readback. Its size is 1,926,976 bytes and SHA256 is `1f6a98f75cc7315ae537763417c9a1a0fe2e6eeea46e0cb7af189fb3dc2871fe`. The payload totals 96,115,449 bytes.

The root review read all 129 tar members and checked every payload hash, size and mode against both the archive manifest and the unchanged live original. It also checked the final report, all 101 current object identities and the preserved original failure. This readback adds no original verifier, native or guest execution. The archive includes the metadata reader's first `KeyError`/exit 1 and its corrected successful readback as separate records.

Restoration uses the previously retained base, tool metadata and verified-prefix checkpoints listed in `checkpoint-dependencies.json`, followed by this final delta. The base contains the original source and build artifacts; the tool companion records the required compiler and guest-tool installations. Keep the recorded paths and exact identities. The intermediate first-verifier-only checkpoint is unnecessary.

This completes the original101 prerequisite and its evidence preservation. `runtime_qualified` remains false and full Linux acceptance remains HOLD. The 102-object wait4 image, host calls, guest boots and broader original test matrix have their own execution gates.
