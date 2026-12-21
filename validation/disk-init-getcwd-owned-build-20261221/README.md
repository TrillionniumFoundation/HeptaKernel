# Owned getcwd build/readback regression checkpoint

The additive User-view caller and ABI remain byte-identical to the published
owned-frame candidate. This checkpoint adds a reproducible native compilation
entrypoint and **34 offline build/readback tests**; it does not itself qualify
native candidate compilation or runtime execution.

## Fresh regression

Both offline workflows run together in isolated Python mode. All **31 commands**
exit zero: **677 tests in 27 suites and four deterministic author checks**.
This comprises the existing 620-test callback workflow, the 23 owned-frame
source tests and the 34 new build/readback tests. All 123 bound input files
remain unchanged across the run. The original per-command output is retained
with its exact byte count and digest in `offline-command-logs.json`.

The separately retained focused run passes the same 34 new tests. It is not
added a second time to the combined test count. Mock compiler subprocesses and
mock object-observer returns are deliberate unit fixtures, never actual HIA
compiler or native-candidate evidence.

## Admission contract

The builder first checks exact author recomposition, complete predecessor
binding and the original qualified User-view compiler. It captures its full
input closure, performs two bounded native compiler invocations and requires
identical ELF bytes. The independently authored contract retains all 19
external providers and one export, with 20 metadata records and 37 relocations.
Only the two existing planner/transfer call counts increase from five to six.
The source, signatures, effects and default runtime remain otherwise unchanged.

The build entrypoint uses create-only output directories and retains original
failed/timeout streams without automatic relaunch. Saved-report verification
rereads current sources, snapshots, original streams, compiler qualification
and exact object metadata. It does not compile, link, load or run the caller.
Successful build status is `COMPILED`, not runtime `PASS`.

## Reproduction

```bash
python3 -I -S -B tools/author_disk_init_getcwd_owned_frame.py --check
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_contract.py
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_build_support.py
```

The complete callback commands are retained in
`.github/workflows/callback-dispatch-contract.yml`; all commands and input
identities from this run are in `offline-regression.json`. The new suite is
also a required step in `.github/workflows/getcwd-owned-frame-contract.yml`.
See `docs/disk-init-getcwd-owned-frame.md` for the separate native build and
saved-readback invocations and their required qualified compiler directory.

## Scope

This checkpoint records zero native compiler invocations, candidate native
calls, actual privileged calls and guest executions. Runtime qualification,
native prelink and a unified mixed-profile gate are not claimed. The default
runtime image is unchanged. Actual User-view compilation, checked complete
provider composition and owned syscall/guest qualification require their own
new observations. Mutable cwd and complete Linux acceptance remain open.
The whole-Linux ledger is unchanged and remains **HOLD**.
