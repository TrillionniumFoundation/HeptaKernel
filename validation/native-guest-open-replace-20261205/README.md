# Native canonical dup2/dup3 OFD lifetime evidence

`checkpoint.json` identifies the exact tested source snapshot, compiler locks,
commands and evidence hashes. The native report records 2,310 checks, six
rejected compiled mutants, and 331 real Linux mixed operations, including 164
dup2/dup3 calls. A real eight-slot Linux FD window permits comparison of
replacement errors, lowest-free allocation and full-table refusal without
synthetic results or excluded calls.

The primary guest campaign uses native syscall MSR setup and initial-user
IRET. Each of eight images binds 35 complete HIA objects. The 16 PC/Q35 runs
include seven controls that must fail at their prescribed observations.
The positive client executes 85 genuine syscalls, including 19 dup2/dup3 calls;
all 85 match the separate raw Linux oracle with the same eight-slot FD window.

`guest-build-report.json.gz` binds sources, native bytes and images.
`guest-report.json` records exact execution outcomes. Serial logs and CPU
traces are retained in `guest-logs.json` and `cpu-traces.json.gz`. The
`legacy-entry-*` reports preserve the same 16-case campaign using 33 native
objects and the older initial-user-entry profile.

The open, positional-I/O, lseek and ftruncate regression reports retain 4,713
native checks and all 86 original PC/Q35 executions after this owner change.
A control's expected failure is not a successful kernel workload; crashes or
timeouts are test failures.

The admitted profile remains two inodes, eight FDs/OFDs and 4096 bytes per
inode. General process ownership and SMP publication are still open; explicit
assembly remains in syscall transport and independent observation. Full Linux
acceptance remains HOLD.
