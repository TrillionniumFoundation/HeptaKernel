# Fixed-root getcwd source and native-harness checkpoint — 2026-12-21

This increment adds a standalone ordinary-HIA syscall-79 owner for the immutable
resident cwd `/` and its explicitly enabled native execution harness. It does not
yet route syscall 79 through the kernel frame or usercopy path. Native compilation,
owner invocation and guest execution are not claimed by these offline results.

## Completed source checks

- Two typed views: saved arguments 128 bytes and logical user window 4,096 bytes.
- Full-width capacity and pointer handling; raw success returns two bytes,
  including the NUL; only the selected `/\0` output bytes change.
- Refusals preserve complete roots and retain size-before-pointer precedence.
- Independent predictions and bounded source walking agree for 4,651 fixtures.
- 17 source/ABI contracts and nine independent-oracle tests pass.
- 27 additional native-harness contracts pass without native execution.
- The expanded offline workflow passes 519 tests across 21 suites.
- The first isolated owner-test launch exposed a missing local import bootstrap.
  Its explicit repair is covered by an isolated child launched outside the repo.

The workflow runs only offline tests and the deterministic author check. The
complete [offline-report.json](offline-report.json) retains each command's stdout,
stderr, result, exact input identities and both isolated preflights. Its inputs
are checked before and after the campaign. The preceding 492-test result remains
in the checkpoint as history with its original truncated-console limitation;
that limitation does not apply to the new complete 519-test report.

## Native execution boundary

The [native harness](../../docs/native-vfs-getcwd-execution.md) is opt-in. Its
ordinary entry point validates the source and finite oracle without compiling,
loading a library, creating native artifacts or invoking the owner. Explicit
native mode requires locked compilers and a fresh output directory. It binds the
four-word two-view ABI, complete object and loaded text, prelink admission,
ordered full-root/canary observations and saved-trace replay. Native mode rejects
optimized Python before creating artifacts. Saved-trace replay is not a second
native execution or an independent semantic proof.

## Exact scope

[checkpoint.json](checkpoint.json) binds eleven source, contract and documentation
files plus the workflow by byte length and SHA-256. The containing publication is
the source revision for a follow-up frozen native campaign. Offline fixture counts
are never substituted for native calls or guest syscalls.

The [owner contract](../../docs/native-vfs-getcwd.md) specifies caller preconditions,
refusal order and deterministic generation. Actual compile/admit/link/invoke,
independently checked retained native evidence, frame/usercopy integration and a
fresh real guest campaign remain separate obligations. General mutable cwd and
full Linux behavior are not implemented.

`runtime_qualified=false`; `full_linux_acceptance=HOLD`.
