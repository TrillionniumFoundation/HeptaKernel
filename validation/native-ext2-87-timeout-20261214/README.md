# 87-object runtime: partial evidence from the 90-minute timeout

**This historical run is incomplete; it does not qualify the complete runtime matrix.** Source: `78aeded8cced44892a22a5a474f35c75e9fb93c8`.

- [Run 49202268980](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49202268980)
- [Cancelled job 151362362676](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49202268980/job/151362362676)
- [Original workflow](https://github.com/TrillionniumFoundation/HeptaKernel/blob/78aeded8cced44892a22a5a474f35c75e9fb93c8/.github/workflows/native-ext2-vfs-syscall.yml)
- [Original recipes](https://github.com/TrillionniumFoundation/HeptaKernel/blob/78aeded8cced44892a22a5a474f35c75e9fb93c8/tools/disk_init_runtime.mk)

## Exact stop boundary

The job began at `2026-12-14T03:48:56Z`; its pinned workflow sets a 90-minute timeout. The log reports `context canceled` at `05:18:56.5564293Z`, followed by `The operation was canceled.` at `05:18:56.5726282Z`, coinciding with that deadline. The aggregate step is marked cancelled. Artifact upload and cleanup subsequently continued until `05:21:54Z`. No test assertion failure appears before the cancellation, but the full matrix did not finish.

The sequential aggregate make command contains 71 targets. It returned from the first 62, then started target 63, `test-disk-init-owned-iovec-runtime`, at `05:16:54.8971378Z`. That target has no completed PASS. The complete ordered target boundary is retained in `partial-observation.json`.

The final completed target was **`test-disk-init-owned-iovec-caller`**, from `tests/test_disk_init_owned_iovec_frame.py`. It printed PASS at `05:16:54.8782913Z`: **325 native caller calls, 285 original one-page differential cases, maximum completed import 1,024**. This corrects an earlier informal description of that result as owned-read.

The last completed guest target was `test-disk-init-owned-open-runtime`, with PASS at `05:16:48.0225162Z`: four boots, 112 actual syscalls, 50 owned-open calls, 2,228 pathname bytes and 558 copied bytes. These observations retain their individual bounded scopes.

## Missing completed coverage

| Target | State |
| --- | --- |
| `test-disk-init-owned-iovec-runtime` | Started and interrupted; no PASS |
| `test-disk-init-owned-piov-caller` | Not started by the aggregate invocation |
| `test-disk-init-owned-piov-runtime` | Not started by the aggregate invocation |
| `test-disk-init-owned-piov2-caller` | Not started by the aggregate invocation |
| `test-disk-init-owned-piov2-runtime` | Not started by the aggregate invocation |
| `test-disk-init-owned-fionread-caller` | Not started by the aggregate invocation |
| `test-disk-init-owned-fionread-runtime` | Not started by the aggregate invocation |
| `test-disk-init-ioctl-cloexec-caller` | Not started by the aggregate invocation |
| `test-disk-init-ioctl-cloexec-runtime` | Not started by the aggregate invocation |

No result is assigned to these nine incomplete or unstarted targets. Completed guest campaigns are not relabeled as zero guest executions, and partial successes are not promoted to a full runtime PASS. Complete matrix qualification remains false and full Linux acceptance remains HOLD.

## Retained evidence

The original unedited log has **266843 UTF-8 bytes**, SHA-256 **4eda3fca5d4ee7366dab66810a26f7b9fd766a6a2a8582d4f79157ddeec0bc8c**. `partial-observation.json` binds source workflow/Makefile identities and exact target results. `jobs.json` and `artifacts.json` preserve API metadata; `manifest.json` binds every other retained evidence file in this directory.

The main [artifact 16718969950](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49202268980/artifacts/16718969950) has **842,173,189 bytes**, ZIP SHA-256 **643b0de3854541fa3313fcfa2ba81917bfcf9516d8e91876b6d52a0bb62e89ef**, and expiration `2026-12-21T05:19:18Z`. The separate [QEMU artifact 16715532400](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49202268980/artifacts/16715532400) has **24,526,950 bytes**, ZIP SHA-256 **18d5fd5039fd674c8982e8dfc2d47ba82dc4960b47f6ee2c63bc6ccc76bd774b**. This commit stores logs and ZIP identities, not copies of these ZIPs.

The later [retry 49218973849](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218973849), source `ade4a88994329d67cfa590b4397501e364fc8934`, is independent and requires its own completed evidence. This historical record neither launches that attempt nor assumes its outcome. Evidence collection executed no new tests.
