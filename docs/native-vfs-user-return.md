# Complete canonical VFS programs through native user return

The canonical open, positional I/O, seek, truncate, descriptor replacement,
and O_TRUNC guest programs can use the same qualified full-register HIA
return operation as the anonymous-memory integration. The option is
`--native-return-compiler-dir`, together with the existing
`--native-entry-compiler-dir`. The original guest programs, raw Linux
oracles, state observers and source-level VFS mutants remain in use.

Core HIA constructs the complete 160-byte return frame from the captured
request. The separately locked `hepta.hia.program.user-frame.v1` terminal
restores every integer register and executes IRETQ. In this configuration,
the selected assembly observer contains zero IRET and zero SYSRET sites.
Its remaining WRMSR site establishes long mode in the 32-bit bootstrap;
the initial CPL3 transition and runtime SYSCALL MSRs use the existing typed
native operations. This integration makes no native SYSRET claim.

## Integration boundary

`gopen_entry` retains its existing capture and dispatch interface. After
dispatch publishes the syscall result and advances the phase, the native
configuration branches to `gopen_native_return`. That adapter copies the
named captured fields into the Core HIA constructor's request; it does not
restore user GPRs or execute a privilege return.

The existing `gopen_saved` array remains 120 bytes. Return RIP and RFLAGS
come from its last two qwords, and user RSP comes from
`gopen_stack_exchange`. The adapter consumes those values dynamically.
A successful image handoff can publish a different RIP, RFLAGS and RSP
through that interface without adding a second return implementation.

The actual syscall code executes through a higher-half LSTAR alias. The
qualified terminal requires its owned frame in the lower canonical half,
so the frame address and next supervisor stack top are explicit linked
addresses. A RIP-relative address in the syscall code would instead select
the higher-half alias. The final ELF checks bind the exact native object
text and require distinct, mapped supervisor request, receipt, frame and
context spans. The supervisor stack remains live throughout preparation
and terminal admission.

The runtime preparation checks both the native return status and its exact
receipt before invoking the terminal. The normal syscall result replaces
saved RAX; the remaining preserved registers retain the original captured
values. Before invoking the terminal, the fixture deliberately poisons
the live R12 register. Successful user code therefore depends on the
terminal actually restoring the saved value.

## Independent observations

The original serial output remains intact. A separate debug port records
the exact 176-byte captured request, 160-byte constructed frame, current
CS/SS/RFLAGS and supervisor RSP. The host independently models every frame
from the captured request and checks each syscall's arguments, return
address, stack, preserved registers and result against the unchanged VFS
scenario. The original Linux oracle still checks its syscall results,
user buffers, shared OFD cursors, descriptor flags and canonical inode
contents after each operation.

The six programs contain 459 original syscall sites. Their 62 existing
positive and mutation images run on both PC and Q35. The lseek
`accept-overflow` control is explicitly distinguished: the original
full-state observer stops its twentieth admitted entry inside dispatch,
before that call constructs a user return. Its nineteen prior return
frames must still match exactly. A failed dispatch is not counted as a
successful prepared return.

The unchanged Linux oracles compare 433 calls. They explicitly retain 26
existing bounded-policy exclusions across open, positional I/O and
ftruncate; those guest cases are still executed, but are not counted as
Linux-equivalent results. The return integration neither broadens those
bounded VFS policies nor treats the excluded cases as completed Linux work.

The O_TRUNC program also runs with two source-authored CPL3 fault probes
after its first syscall. The first reads a supervisor-only address and
must produce #PF error 5 at address 0x100000. The second writes the RX user
code and must produce #PF error 7 at address 0x400000. Both hardware frames
contain RF. The handler captures all fifteen GPRs, the exact error and
hardware frame, changes only the recovery RIP, and uses the same Core
constructor and native terminal. It preserves the real null supervisor SS
installed by interrupt entry. User code checks all fifteen distinct GPR
values after each fault, then finishes the full 89-call program.

A second positive variant changes the first return RIP, RFLAGS to 0x246,
and user RSP to 0x601f40. The new user entry checks the actual stack and
flags before resuming the original program and both fault probes. This is
a controlled context-handoff test. It does not claim to load or execute an
ELF file. The subsequent real-loader integration is documented in
`docs/native-file-exec-user-return.md` and has its own Linux execution,
publication-state, physical-page and return-control evidence.

Four additional dependency controls require precise observed failures:

| Deliberate control | Required witness |
| --- | --- |
| Replace the native IRET with NOPs | Exact CPL0 terminal sentinel; stack at the admitted frame's RIP field |
| Omit native R12 restoration | Exact CPL3 failure with R12 equal to the live poison |
| Refuse null current SS | First real #PF followed by the exact native caller-SS guard on the owned kernel stack |
| Compile a Core constructor that copies R13 into R12 only for faults | First syscall succeeds; the first fault return reaches CPL3 with exactly the wrong R12 value |

The first three are explicit native-object dependency mutations, never
release artifacts. The fourth is independently compiled authored HIA.
The qualified compiler profile's separate source-mutation suite remains
the evidence for compiler lowering and guard admission.

## Reproduction and retained identities

Use the three compiler directories from the existing Core, kernel, and
user-frame locks, plus QEMU 10.0.13:

```sh
make test-guest-native-vfs-return \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The command runs all six unchanged Linux/guest oracles and the twelve
additional PC/Q35 fault, handoff and dependency-control executions. Its
report retains exact source inputs, compiler identities, generated source
mutations, native object text bindings, final ELF and Multiboot hashes,
MSR readbacks, raw return records and processor exception traces. The
sources, compiler identities, objects, images and raw observations are
revalidated at the end. Both original compilers must reject the exact
full-user-frame terminal source; no original lock is replaced.

The added GitHub workflow reproduces the three compilers from pinned
upstream commits and runs the same Make target using the pinned emulator
package and executable hash. Its presence is a reproducible CI gate, not
a claim that a remote runner has already executed it.

## Remaining obligations

The raw syscall and exception capture, capture-layout adapter, bounded
dispatch coordination and independent observations remain explicit
assembly. The single-CPU fixture does not establish scheduler integration,
concurrent address-space lifetime, nested exception/NMI safety or a complete
Linux signal-return contract. The real file-backed ELF integration uses the
same return operation, with its own separate qualification. Full Linux
acceptance stays HOLD.
