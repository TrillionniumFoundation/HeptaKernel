# Complete atomic64 core CI evidence — run 52979265949

This capsule retains the complete original GitHub Actions artifact from commit
`720d6eb289ea849cfc81662872a4f38808deb84d`.
Run 52979265949, job 164034124268, the atomic64 core campaign, the final
mode-preserving archive and the artifact upload all completed successfully.
The artifact ID is 18336361277. Original run/job/artifact metadata and the
complete decoded job log are included.

## Actual independent CI campaign

| Original source | Original native report | HIA calls returned | Original C calls returned | Independent saved-record result |
| --- | --- | ---: | ---: | --- |
| Correct atomic64 core | PASS | 65,402 | 61,038 | PASS |
| fetch-add-returns-new | FAIL | 1 | 1 | CONTROL_REJECTED_PASS |
| try-cmpxchg-drops-expected | FAIL | 2 | 2 | CONTROL_REJECTED_PASS |
| Complete campaign | Three original reports retained separately | 65,405 | 61,041 | PASS |

The correct source completed 8,146 sequential cases, 26 trials with eight native
pthreads, and 64 two-thread set/RMW trials. External CAS retries are counted from
actual returned calls. The two implementations are not required to have equal
retry counts; internal compiler-generated retries are not claimed as calls.

The first deliberately incorrect source returned the new value for f12 where the
original C returned the old value. The second failed f15 by leaving the caller's
private expected word unchanged after a failed compare/exchange. Their exact
first return events and original 4,096-byte before/subject/reference memory
pages were re-read. Their original reports remain FAIL.

All six author/build/native entry checks under -O and -OO returned the exact
assertion-required diagnostic before creating an output directory. Their
original argv, exit status and complete streams are retained. The CI campaign
performed six HIA compiler invocations and three C compiler invocations, with
zero guest executions. The complete 13-command campaign is preserved.

## Exact original artifact

The ZIP is 38,925,861 bytes with SHA256
`7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692`.
Its 38 consecutive parts preserve every original byte. The original tar is
36,601,492 bytes with SHA256
`83dad004136491a2f1a81bff77cb7d2f994c5d47dd79a57ea1d281038e34985f`.
The original index binds 11,216 members containing 297,457,455 bytes of regular
file payload. Every member's kind, size, SHA256 and mode was verified. The
original root mode is 0700, and all 9,272 frozen source files match their
original Git blob identities.

The archive includes every preceding atomic64-unless, signed, bitops and llist
step, all source files, compiler inputs/outputs, original libraries, raw return
records and loaded-image observations. Convenient unmodified core reports,
failure records and command streams are also exposed under `original/`.

The executor reset after the first full ZIP readback and after 12 parts had been
stored as Git blobs. A fresh authorized materialization of the same pinned
artifact reproduced the whole ZIP and every part exactly; the remaining 26
parts were then stored. No completed native campaign was repeated.

Earlier pre-CI local native traces became unavailable during a different
executor reset. This CI campaign is independent and does not reconstruct,
substitute for, or claim custody of those missing local traces.

## Restore and read saved evidence

From a checkout containing this directory:

```sh
python3 -I -S -B restore_capsule.py --capsule-dir . --output /tmp/atomic64-core-ci-restored
```

The output must be new and outside this capsule. The restorer checks every
listed file and part, reassembles and reads back the original ZIP, verifies the
entire original tar/index inventory, preserves all modes, then re-reads the
original return and memory records. It invokes no compiler, native worker,
subject library, reference library, guest or original main entry point.

The portable reader uses the unchanged original verify_execution function body.
A separately recorded checked(row) adapter binds each original absolute path
to the exact retained archive member and verifies its byte length and SHA256.
Original reports, raw events and source files are never rewritten. Original
device/inode/timestamp observations are historical records; they are not
claimed to describe the recovery host. External tool bytes are bound to the
actual llist captures already present in this same original CI archive.

The portable readback independently reproduces all three actual call counts,
checks the two precise error cases and six entry refusals, verifies both
sealed images and all loaded-text observations per source, and reads back all
347 consumed files. `capsule.json` binds the original artifact and its companions.
The publication manifest also binds the separately executed full restoration
proof.

## Scope

The results cover bounded x86-64 native behavior in owned, aligned, writable
ordinary RAM, with the pinned original Linux C headers and explicit host
transport. They do not establish all-architecture memory ordering, kernel
runtime adoption, hardware or guest execution, or complete Linux rewrite
acceptance. Those broader gates remain HOLD.
