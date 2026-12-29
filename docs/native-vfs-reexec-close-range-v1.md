# Native close_range CLOEXEC across real exec

## Result and scope

This opt-in native guest profile connects the existing HIA close_range owner to
the existing HIA exec publication path. It exercises a range mark before failed
and successful exec. The fresh ai395 run at
`/home/qq/heptakernel-b6dee9659703/close-range-r1` passed on QEMU `pc` and
`q35`; its independent saved replay passed all eight report controls.

| Native guest measurement | Count |
| --- | ---: |
| Positive guests, six cases on two boards | 12 |
| Compiled incorrect-graph control guests | 4 |
| Raw syscall captures in positive guests | 846 |
| Selected native return frames in positive guests | 834 |
| Successful exec publications in positive guests | 36 |
| Actual HIA close_range calls in positive guests | 36 |
| Failed exec calls in the new post-prefix lifecycle | 34 |

The exact same successful parent/child ELF bytes separately completed A/B/A
exec on host Linux `7.0.0-38-generic`: 68 syscalls, three range calls, two new
failed execs and three successful execs. That is a host reference, not execution
of the pinned Linux source tree. Saved replay performs no new guest execution,
HIA compilation or subject call.

Scope remains the existing bounded one-CPU, eight-fd/eight-OFD, two-inode RAM-file
fixture. Assembly supplies transport and observation. The production range and
exec owners are unchanged. Reports retain `default_runtime_adopted=false`,
`all_target_code_hia=false` and `full_linux_acceptance="HOLD"`.

## Executed lifecycle

The original 24-call prefix installs and enters alpha. Alpha writes the beta
ELF, closes its writable beta description, opens alpha and makes three aliases
of one OFD. A real `close_range(0, 1, CLOSE_RANGE_CLOEXEC)` marks two aliases.

The program checks all three flag states, sets a shared offset to five, attempts
exec with an invalid argv pointer, and checks that failed exec preserves marks
and offsets. Publication-refusal cases add another real refused exec and check
before retrying successfully.

Beta verifies that only the marked fds disappeared. It reuses fd zero, checks
that its old CLOEXEC bit is clear, makes a new alias, marks only fd zero and sets
the new OFD offset to seven. Another invalid-argv exec must preserve the complete
state; applicable refusal cases fail once more before retry.

The final alpha entry checks fd zero was closed, its surviving alias has offset
seven, the older independent OFD still has offset five, and a pre-existing beta
reader retains offset three. It checks fd reuse, ordinary range-close, dup
reuse and a shared offset of eleven before exiting.

Cases are `ok`, `second-materialization`, `second-cas`,
`third-materialization`, `third-cas` and `third-cloexec`. Each completes
three successful publications with the original A/B/A physical-page and CR3
witnesses. The refusal cases reuse the existing exec fault controls.

## Native ownership and checks

The new observer transports the captured 128-byte syscall record to unchanged
`src/x86_vfs_close_range_syscalls.hepta` and returns its actual reply. It
does not synthesize results or mutate fd flags.

| Tag | Bytes | Captured data |
| --- | ---: | --- |
| E | 9152 | saved128 plus full canonical9024 before the HIA call |
| F | 9264 | phase, HIA code, saved128, reply96, canonical9024 after the call |

Every range record is compared with a complete independent model generated
before guest execution; inode and exec-pin bytes must be unchanged. The
original raw-frame reader runs with unchanged function bytecode after these
additional records are checked and removed from its stream. The new independent
transition and continuation table are explicit scenario extensions.

Existing checks retain actual captured registers, preserved GPRs, selected
native return frames, CPL3 startup snapshots, loaded object text, ELF content,
publication pages, guard rejection, final state and exact marker counts. A
compact syscall macro preserves full GPR checks and the original 3840-byte
ELF bound.

Two actual recompiled-HIA controls run on both boards:

- `range-omits-cloexec` keeps a zero result while omitting the mark. The
  full-state reader rejects phase 31 and the user comparison traps.
- `second-exec-omits-close` retains initial publication but omits a later
  CLOEXEC fd publication. The saved stream is rejected, with two publication
  attempts observed and no successful completion marker.

All four control guests exit 35. All twelve positive guests exit 45 with exactly
three publication markers. Saved-report controls reject changed status, expanded
scope, missing board, duplicated case, changed model count, changed native
result, missing compiled control and inflated aggregate counts.

## Reproduce

Include `tools/vfs_reexec_close_range_v1.mk` from the main Makefile:

```sh
make test-guest-native-vfs-reexec-close-range-v1 \
  HEPTA_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/capture \
  QEMU=/path/to/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/qemu-system-x86_64 \
  NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT=/fresh/absolute/output
make replay-guest-native-vfs-reexec-close-range-v1 \
  NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT=/fresh/absolute/output
```

The runner copies source trees, freezes the imported source closure and rechecks
it after execution. Original profiles are not edited. Output directories and
replay files must be fresh. TMPDIR must permit execution and have capacity for
the host reference.

The saved reader requires recorded artifact paths and tool identities to remain
available. The evidence archive preserves original reports and run bytes
without rewriting their absolute-path provenance.

## Evidence and recovery

See `validation/native-vfs-reexec-close-range-v1-20261228/` for the report,
saved replay receipt, full run archive and per-file integrity manifest.

An earlier cloud execution became inaccessible when its executor went offline.
It is not counted as committed evidence. Three files were recovered from retained
tool output; five were reconstructed from the retained scenario and repository
fixtures. The full ai395 campaign and saved replay were executed afresh; this
evidence rests on those new observations.
