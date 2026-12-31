# Qualify an existing runtime104 composition

`tools/qualify_disk_init_memory_commit_runtime_v1.py` runs the original runtime104
qualification commands against an existing, unmodified build report. It does
not compile or compose another kernel. This is useful after a completed build
or after an independently verified runtime101 recovery followed by the original
runtime102, runtime103 and runtime104 constructors.

The five stages are the original runtime104 builder's `--verify-only`, the
original final-image binding controls, the original pure-data controls, the
original runtime104 runner with `--suite all`, and that runner's saved
`--aggregate`. The full matrix has 24 cases across runtime, anonymous memory,
mprotect and usercopy. The build verifier and both guest commands retain the
existing 7,200-second process deadline; the two control commands retain the
existing 1,800-second deadline. Existing original acceptance rules are unchanged.

```sh
LC_ALL=C LANG=C \
MKE2FS=/absolute/mke2fs DEBUGFS=/absolute/debugfs E2FSCK=/absolute/e2fsck \
/usr/bin/python3 -I -S -B tools/qualify_disk_init_memory_commit_runtime_v1.py \
  --build-report /absolute/runtime104/report.json \
  --qemu /absolute/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/fresh-disk-backed-output
```

The e2fsprogs environment overrides are optional when those tools are already
on `PATH`. The original fixture provider resolves the same overrides. Choose
a fresh output directory outside the source checkout, on a filesystem with
space for the complete guest evidence. The shared original process supervisor
places `TMPDIR` in a private `temporary` subdirectory there, records exact argv,
environment overrides, exit status and raw stdout/stderr, and cleans only its
own process group. Previous output is never overwritten.

The entry freezes the selected raw build report, both kernel image identities,
QEMU and e2fsprogs identities, and its direct source dependencies. Every stage
must leave those inputs unchanged. The final receipt cross-binds the original
execution and saved aggregate to the exact selected report and image. Only
the original runner and aggregate grant runtime qualification. Final-image
mutations and synthetic data controls do not count as guest executions.
The build report remains `BUILT`; the separate campaign can become `PASS`
after all five original commands pass. Default installation remains false and
whole-Linux acceptance remains `HOLD`.

The bounded transport tests use explicit metadata fixtures, without a HIA
compiler, native kernel or guest:

```sh
/usr/bin/python3 -I -S -B tests/test_disk_init_memory_commit_runtime_campaign_v1.py
```
