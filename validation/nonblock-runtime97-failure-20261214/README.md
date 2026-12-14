# Runtime97 NONBLOCK fixture failure — observed 2026-12-14

This directory preserves the completed failure of source `f14f19cdb00745f12f914c7c1c51d7f83fc1bc75` in [run 49292680183](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49292680183), [job 151663912392](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49292680183/job/151663912392). The job ran from 2026-12-14T13:19:45Z to 2026-12-14T15:11:20Z. The 180-minute limit did not cause this failure.

## First observed failure

At **14:59:44 UTC**, `test-disk-init-nonblock-runtime` raised `AssertionError: ('append-write', -28, 13)` in the independent host expected-model consistency check, invoked during QMP frame dumping. The printed `-28` is the oracle's row value; it is **not an extracted guest syscall result**. The complete guest result comparison and final coordinated receipt did not complete.

The exact failed source still authors the real alpha file with **4096 bytes**, equal to the canonical inode capacity, while its preparation-only fixture uses **2399 bytes**. After O_APPEND is enabled, the original positive append case expects 13 bytes without first shrinking the real file. The independent write admission model has zero remaining capacity and returns `-28`. All eleven source excerpts in `source-diagnosis.json` were checked against complete files fetched at this exact commit. The shared oracle and real fixture generator blobs are identical to the previously observed runtime96 failure.

The corrective source `ecdaed28fe709ce37977edf7c6cd151a414c8ec8` belongs to a separate runtime98 run. Its later outcome cannot change this runtime97 failure.

## Partial observations and limits

The workflow declares **95 distinct aggregate targets**. The full matrix did **not** pass. Its later positional-provider stage and final coordinated-runtime receipt were skipped. All **163 standalone single-line JSON records** are retained, including progress records; this number is not a passed-target or execution count.

The log separately records NONBLOCK host PASS (36,486 owner entries, 16,396 original-router calls and 604 Linux fixtures), NONBLOCK static-binding PASS, fault-publication host PASS and the final callback-observe binding PASS. These records retain their own original scope. In particular, fault-publication's 1,330 originals include 1,307 guarded calls, 19 protected bad-shape entries and 4 fault-observation entries, rather than 1,330 ordinary normal returns. Its 36 compiled normal-return entries and 4 compiled fault-order entries are separate. This evidence collector ran none of those tests.

At 15:08:43 UTC, a previously running callback-observe binding target finished successfully while make waited after the NONBLOCK failure. Its success does not qualify the failed aggregate. The preserved binding records' historical 95/96-object graphs also do not establish runtime97 acceptance.

## Retained identities

The complete decoded job log is **271664 bytes**, SHA-256 `2a4c9e39058389b9c7ddb6a1841ec3d824f19a3b547e2af4e303941b380e476c`.

The full runtime artifact is [16768287427](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49292680183/artifacts/16768287427), **853,315,016 bytes**, SHA-256 `1c5f2e86697c585c8eec777252e6d0714178be28fac57ea3ffd5b1542c505771`. The separate qualified-QEMU artifact is also recorded in `artifacts.json`. API identities match the upload log. Neither ZIP was downloaded or executed by this collector; artifact contents were not independently re-read. The full artifact expires at **2026-12-21T15:09:12Z**.

`manifest.json` binds every other retained file. Original source, test, compiler, workflow and refs were not changed. **runtime_qualified=false; full_linux_acceptance=HOLD.**
