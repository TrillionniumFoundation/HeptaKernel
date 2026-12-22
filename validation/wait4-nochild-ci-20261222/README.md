# Wait4 candidate CI preparation — 2026-12-22

This checkpoint contains the new tool qualifier, cold execution workflow and
unchanged-source preparation evidence. It does not qualify runtime101 rebuilding,
the 102-object image, native wait4 calls, guest execution or default promotion.

- 37 retained original source tests passed.
- 26 new tool boundary tests and 12 new CI boundary tests passed.
- Real restored QEMU bindings: 169 payload files, two paused initializations,
  three portable e2fsprogs 1.47.0 version checks, unchanged consumer readback.
- A separate system e2fsprogs 1.47.2 check passed with all eight dependencies.
- The cloud system-tool attempt failed because mke2fs was absent; its original
  FAIL report is retained alongside the successful portable route.
- New HIA subject calls and guest executions: zero. Hosted CI: not executed.

The archive retains exact new source files, raw test stdout/stderr, tool reports
and every system-tool command stream. Original absolute paths are unchanged.
External emulator/compiler/library payloads are not included in this preparation
archive; restoring these reports alone cannot replay a kernel campaign.

The archive receipt verifies every archived size/hash/mode/link; its PASS is
archive integrity, while the run status remains PASS_PREPARATION_ONLY.
