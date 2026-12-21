# Fixed-root getcwd source and native execution checkpoint — 2026-12-21

This increment adds a standalone ordinary-HIA syscall-79 owner for the immutable
resident cwd `/` and its explicitly enabled native execution harness. It does not
yet route syscall 79 through the kernel frame or usercopy path. Offline results
and the separately completed native campaign are recorded with distinct source
bindings; neither is substituted for real guest syscall 79 execution.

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

## Completed native execution

Frozen source `14f71c9e1d02243b6ab8fa4814fdc33898988d33` passes **4,651 actual
HIA native calls**: 4,281 publications and 370 preserving refusals. The run uses
Python 3.14.4 and first passes 53 isolated owner/oracle/harness tests. Native job
`1a29897d6a7-d253-3768` and saved-evidence reader `1a298999e29-d253-377b` both exit
zero with complete, durable, untruncated logs.

The independent reader verifies 16 frozen publication inputs, clean source HEAD,
and all **132 retained manifest members (4,389,732 bytes)**. It independently
rehashes report, build report, trace and manifest identities before and after
same-oracle saved-byte replay, with native entrypoints disabled. Replay checks
9,302 ordered events, 19,631,358 complete-root bytes, 595,328 canary bytes and
8,562 published output bytes. It adds no native calls or independent semantic
proof. The primary build reports 115 source inputs; the reader's direct original
source-path checks cover the 16 publication inputs, not all 115 paths.

The full process receipts, counts and retained-artifact identities are in
[native-execution.json](native-execution.json). The report SHA-256 is
`1bfff46df4ca2c8e272436d0ac3211e2da2d80fb6b8a86b79c69c626f642faeb`;
complete object, linked and loaded executable text agree on
`51f18fe042210cd0088860d30c582c12357d10531da261791d0c70a416bb5127`.

## Exact scope

[checkpoint.json](checkpoint.json) binds eleven source, contract and documentation
files plus the workflow by byte length and SHA-256 at the frozen execution
snapshot. Later receipt-only documentation edits do not rewrite that manifest or
the earlier offline report. Offline fixture counts are never substituted for
native calls or guest syscalls.

The [owner contract](../../docs/native-vfs-getcwd.md) specifies caller preconditions,
refusal order and deterministic generation. Compile/admit/link/invoke and the
separate retained-byte verification now pass. Frame/usercopy integration and a
fresh real guest campaign remain separate obligations. General mutable cwd and
full Linux behavior are not implemented.

`runtime_qualified=false`; `full_linux_acceptance=HOLD`.
