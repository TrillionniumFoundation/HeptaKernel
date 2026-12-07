# Complete native return through alpha, beta and alpha again

The bounded three-exec caller now uses the qualified HIA full-register return
constructor and typed user IRET terminal at every returning syscall. The
existing native publisher performs all three actual image replacements. The
campaign exercises the same alpha/beta inode lifetime, CLOEXEC transitions and
A/B/A physical backing reuse described in `vfs-guest-file-reexec.md`.

`tests/build_guest_file_reexec.py --native-return-compiler-dir DIR` selects the
two existing native return objects and the existing capture adapter. The
native-mode boot object contains no assembly IRET or SYSRET instruction.
Every linked HIA object is compared byte for byte with its original compiled
text. The user-frame compiler retains its separate lock and exact qualified
terminal identity; the original Core and kernel compilers must still reject
that terminal source.

## Three publication and return boundaries

Before each successful handoff, a separate debug channel exposes the complete
9,024-byte canonical state and plan, all 12,288 materialized code/data/stack
bytes, the live page-table root, selected directory and three actual leaf
entries. An independent Python state/layout model checks every byte and
requires the following sequence:

| Launch | Generation | Inode and epoch | Argument | Code frame |
| --- | --- | --- | --- | --- |
| alpha | 2 | alpha, 1003 | `alpha` | `0x800000` |
| beta | 3 | beta, 2001 | `beta` | `0x803000` |
| alpha again | 4 | alpha, 1005 | `done` | `0x800000` |

Each successful return must use entry `0x4000b0` and the stack pointer in its
independently checked plan. Ordinary returns must use the current program's
actual reusable syscall continuation and `RSP = 0x602000`. The captured
request, every one of the twenty prepared frame words, live supervisor
selectors, disabled supervisor IF and owned supervisor stack are checked at
each return. The observer follows the complete canonical file and descriptor
model across the three images; it does not reset state at a handoff.

The loaded programs independently save all twelve syscall-preserved GPRs on
their own stack and compare the actual registers after each returning
syscall. They also check RAX, RCX, R11, their stack pointer and the stack guard.
R12 contains the expected result and R15 the real user continuation. Exported
labels allow the external observer to bind those changing values to the
loaded ELF. No expected policy result comes from the kernel implementation.

The qualified campaign uses the original single arguments `alpha`, `beta`
and `done` with an empty environment. The bounded argv/envp implementation
and its separate vector qualification remain unchanged. The native mode's
normal parent/child ELF files are 3,546 and 1,484 bytes; the same two byte
strings execute the full alpha/beta/alpha sequence under raw Linux execve,
ending with exit status zero, the restored alpha file and the expected
`TAIL` prefix in beta.

## Exact refusal and corruption observations

The five existing second/third-publication refusal cases retain the current
image and pending CLOEXEC state, return EIO, and successfully retry. The
previous executable-pin and exec-generation mutations remain independently
compiled controls. The latter deliberately destroys the old image before
the preservation observer rejects it; that outcome remains a rejected
mutation rather than a supported failure behavior.

Six additional HIA constructor mutations target a specific continuation
during or after the second or third successful exec. Each runs on PC and Q35:

| Mutation at each launch | Required observed outcome |
| --- | --- |
| Retain the outgoing stack pointer | CPL3 read page fault at `0x602008`, at the new ELF entry |
| Return to removed code at `0x500000` | CPL3 instruction-fetch page fault at exactly `0x500000` |
| Lose R12 on the next ordinary syscall return | The loaded program reaches its exact UD2 register-check failure |

The control must have the expected number of successful publications and
admitted calls before that exact event. All fifteen GPRs in the actual CPU
fault trace must equal the corresponding prepared native frame. A timeout,
an unrelated fault or a generic process failure does not satisfy a control.

## Retained qualification

`validation/native-file-reexec-user-return-20261206/` retains the completed
source-bound report, actual compiled objects, linked images, Linux oracle,
serial logs, interrupt traces and binary frame records. The campaign passes
28 native-return PC/Q35 executions and checks 1,510 complete return frames.
It separately rebuilds and executes all 16 original-mode cases. All original
parent/child user ELF bytes are checked against their immutable historical
hashes; historical kernel image differences caused by later source changes
are explicitly recorded.

The earlier 16-run/966-frame progress checkpoint remains marked `PARTIAL`.
The complete campaign is a separate retained execution; it does not inherit
an unobserved result from that checkpoint.

Run:

```sh
make test-guest-file-reexec-native-return \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The exclusive single-CPU owner, two inodes, eight descriptor/OFD slots,
one-page input snapshot and fixed private backing banks remain the runtime
contract. This qualifies three successful handoffs and the first complete
bank-reuse cycle. General repetition, process teardown, original huge-page
reclamation, SMP lifetime protection and full Linux process semantics remain
open. Bootstrap, capture/layout coordination and independent observations
remain explicit assembly. Full Linux acceptance remains `HOLD`.
