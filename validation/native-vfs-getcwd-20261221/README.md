# Fixed-root getcwd source checkpoint — 2026-12-21

This increment adds a standalone ordinary-HIA syscall-79 owner for the immutable
resident cwd `/`. It does not yet route syscall 79 through the kernel frame or
usercopy path, and it does not claim native compilation, native invocation or
guest execution.

## Completed source checks

- Two typed views: saved arguments 128 bytes and logical user window 4,096 bytes.
- Full-width capacity and pointer handling; raw success returns two bytes,
  including the NUL; only the selected `/\0` output bytes change.
- Refusals preserve complete roots and retain size-before-pointer precedence.
- Independent predictions and bounded source walking agree for 4,651 fixtures.
- 17 source/ABI contracts and nine independent-oracle tests pass.
- The expanded offline workflow test set passes 492 tests across 20 suites.
- The first isolated test launch exposed a missing local import bootstrap.
  Its explicit repair is covered by an isolated child launched outside the repo.

The workflow adds only offline tests and a deterministic author check. The
492-test receipt verifies stable input identities before and after execution;
documentation-only additions follow that run. Its full final console JSON was
tool-output-truncated, so the checkpoint retains only the observed final summary,
per-suite counts and terminal success rather than inventing missing raw output.

## Exact scope

[checkpoint.json](checkpoint.json) binds the seven source/contract/documentation
files and workflow by byte length and SHA-256. The publication containing these
identities is the source revision for follow-up native qualification. Offline
fixture counts are never substituted for native calls or guest syscalls.

The [owner contract](../../docs/native-vfs-getcwd.md) specifies the calling
preconditions, refusal order and deterministic generation. Compilation and
prelink admission, native four-word invocation, complete replay evidence,
frame/usercopy integration and fresh guest execution are independent remaining
obligations. General mutable cwd and full Linux behavior are not implemented.

`runtime_qualified=false`; `full_linux_acceptance=HOLD`.
