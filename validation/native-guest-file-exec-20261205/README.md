# Canonical file-backed execve evidence

`checkpoint.json` binds 89 source files, both unchanged compiler pins, the
commands actually executed and the retained report/log/trace bytes. The base
commit is this VFS worktree's published O_TRUNC component; it is not a claim
that unrelated concurrent mainline work was replayed here.

The exact native kernel-profile object passes 1685 nonprivileged admission
and finalization checks. These include independent ELF/FD graph models,
every captured qword, argument and generation boundaries, alias refusal and
read-only canonical-state/request pages. Privileged phase 2 executes in the
actual guest campaign, not in a host simulation of CAS or CR3.

The same retained `payload.elf` is written into the guest's canonical inode by
real openat/pwrite/ftruncate calls and executed by Linux. The Linux child
checks 23 raw prefix syscall results plus descriptor flags and cursors after
each call, executes that identical 3089-byte ELF and exits 0. The new program
checks initial arguments and auxv, BSS, CLOEXEC removal, shared/independent
cursors, executable write exclusion and reclaimed FD/OFD reuse. Its final
file write leaves `beta` equal to `UVGOEXEC`.

Nine guest images each bind 39 complete native objects to their final machine
text. All 18 PC/Q35 executions have exact expected outcomes: ten successful
observer completions, including three refusal-and-retry cases and an actual
old-code user page fault, plus eight rejected native mutation executions.
The normal program makes 44 syscalls; injected rejection/retry programs make
45; the old-code fault program makes 43. The four mutation failures are
expected controls, not successful workloads.

Failed attempts preserve all 9024 canonical bytes, old code/data/stack, and
all mapping address/permission bits. Only CPU-maintained A/D bits are excluded
from the old paging-byte comparison. Materialization, captured CLOEXEC and
CAS failures return to the old running program, which retries successfully.
After successful CAS there is no fallible policy step before the prevalidated
FD/OFD state, executable pin and CR3 refresh finish publication.

The regression artifacts retain all 22 existing O_TRUNC PC/Q35 outcomes,
including its original 89-syscall positive program and ten negative controls.
Reports preserve full source/object identities, serial output and CPU traces.
Gzip streams are deterministic containers; their uncompressed content is
JSON. Reproduction commands and limitations are described in
`docs/vfs-guest-file-exec.md`.

Full Linux acceptance remains HOLD. This is a single-owner static two-segment
ELF profile with two files, eight FDs/OFDs, 4 KiB inode backing, one argument
and an empty environment. Successful repeated exec, general process teardown,
credentials, execute permission, dynamic linking, complete Linux auxv, frame
reclamation and SMP publication remain open. Syscall 60 is a fixture exit
observer; syscall register capture/return and fault observation remain
explicit assembly.
