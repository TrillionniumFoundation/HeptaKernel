# Observed Linux VFS combo reference failure — 2026-12-14

This directory retains the failed GitHub Actions observation at source `c140549d67563f9f00ffb7536a78ffb908d525be`. It does not change source, tests, workflow, acceptance thresholds, or repository refs.

## Actual result

[Run 49237269516](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49237269516), [job 151475032988](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49237269516/job/151475032988) concluded **failure**. The job ran from **08:52:23 to 08:54:27 UTC on 2026-12-14**. Installation and all compiler-bootstrap steps succeeded. Step 10, “Common Linux snapshot and linked IO after real exec,” failed at 08:54:17 UTC.

The first exception is the normal-exit assertion in `tests/test_guest_native_vfs_exec_pio_syscalls.py:420`. It was reached through `test_guest_native_linux_vfs_combo.py:571 → 535`. The retained value is the raw `os.waitpid` status **132**; its Linux wait-status interpretation is **SIGILL (signal 4), core-dump flag set**, with no normal exit. A core file has not been inspected.

The child output contains the complete `READY_FOR_EXEC` JSON prefix: **37 records, phases 0–36**. It does not contain a successful post-exec result. The outer assertion at combo line 618 and the subsequent make exit 2 follow this first failure.

## What the evidence establishes

The first case is `ok`. Source line 571 invokes the Linux reference before the `pc`/`q35` observation loop at lines 572–574. The failed run therefore completed **zero observations in that case loop**. This does not assign a total native or guest execution count to earlier helper and bootstrap work.

The two relevant test files are byte-identical by Git blob at main `3607063113da37bd3b9b5fa8f09e1ff096d6eac9`, the tested `c140549d67563f9f00ffb7536a78ffb908d525be`, and later main `da3dfb65e8c959839fb66caabe63e650c820538e`:

| Path | Git blob |
| --- | --- |
| `tests/test_guest_native_linux_vfs_combo.py` | `e58bd27be52a1d7a276ff95a8e28beb429157491` |
| `tests/test_guest_native_vfs_exec_pio_syscalls.py` | `cb15f376f409fdcc85176d5518d831e590e70ff3` |

These observations locate the failure in an existing Linux-reference path. They do not establish whether host execution policy or later ELF fixture behavior caused the signal. They do not establish a causal connection to the subsequent 87-object runtime promotion. **The SIGILL root cause remains unknown.**

## Retained identities

The original decoded job log retains its leading UTF-8 BOM. It is **166,031 bytes**, SHA-256 `0bb887c577bbf2c736a9ba3b8caff9ff74e04b8a066652ad350abed3f1d5871b`.

GitHub retained artifact **16733185790**, named `native-linux-vfs-combo-c140549d67563f9f00ffb7536a78ffb908d525be`: **16,393,085 bytes**, SHA-256 `690a0d09fe94f3f3b97279cfba6efd32ca6833f72c931c0a34ca486f3fd22287`. The run-artifacts API reported the archive present and unexpired when retrieved. Its reported expiry is 2026-12-21T08:54:18Z. This evidence update did not download, unpack, or independently rehash that ZIP.

`run.json`, `jobs.json`, `artifacts.json`, and `source-commit.json` retain API metadata. `failure-observation.json` labels derived facts and their limits. `linux-reference-prefix.json` transcribes the complete JSON object embedded in the first assertion. `manifest.json` records byte counts and SHA-256 values for the other retained files; it excludes itself.

## Qualification boundary

This is historical **failed CI evidence**. It grants no PASS for this campaign, no completed pc/q35 case acceptance, and no full-Linux qualification. `full_linux_acceptance` remains **HOLD**. The collection and transcription added **zero executions**. No native test, ELF, machine code, or reproduction was executed while preparing this evidence.
