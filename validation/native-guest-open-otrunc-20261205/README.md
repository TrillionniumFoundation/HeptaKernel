# Native O_TRUNC inode and descriptor publication evidence

`checkpoint.json` binds the tested sources, compiler locks, commands and
retained evidence. The native report contains 4962 checks, six rejected
compiled mutants, 368 real Linux mixed operations including 66 truncating
opens, and six additional actual FD-exhaustion ordering checks. The Linux
reference owns a real eight-slot FD window; errors are not synthesized.

The primary guest profile uses native syscall MSR setup and initial-user
IRET. Its 11 images bind 35 complete native objects each. All 22 PC/Q35
executions meet their exact positive or negative observation. The positive
client performs 89 genuine syscalls, including 17 truncating open requests;
all 89 calls match the independent Linux oracle without excluded operations.

Five native mutants and five transport controls validate inode publication,
FD/OFD publication, canonical zeroing, fresh-OFD identity, native primitive
zeroing, original-size binding, FD-stage and RAM-tail integrity, and both
sides of pathname/allocation error precedence. Expected control failures
are not successful kernel workloads. Crashes and timeouts are failures.

The complete native and guest reports, source/machine-byte bindings, Linux
history, serial logs and CPU traces are retained. `legacy-entry-*` repeats
the same 22 cases with 33 native objects and the earlier initial-entry path.
Five preceding VFS campaigns retain 7070 native checks and all 102 original
PC/Q35 execution outcomes after the shared path and owner changes.

The admitted scope remains two flat names, eight FDs/OFDs and 4096 backing
bytes per inode. Existing shared and independent cursors are preserved,
including INT64_MAX. O_RDONLY|O_TRUNC is supported as observed on Linux;
O_TRUNC is not retained in OFD flags. General process ownership, filesystem
permissions, namespace traversal and SMP publication remain open. Assembly
still performs syscall transport and independent observation. Full Linux
acceptance remains HOLD.
