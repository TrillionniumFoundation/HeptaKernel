# Additive syscall32 task-pair guest

This explicit guest target connects `task_pair_syscall32_authority.hepta` to
the existing two-task normal CPL3 fixture. The original pair authority, ABI,
normal guest, builders, and default targets stay byte for byte unchanged.
The native input is a verified three-object syscall32 report. Its complete
caller, raw-wait, and terminal objects are copied without recompilation;
16 unchanged Core bootstrap sources are compiled twice each and bound in full.
The three ordinary objects retain their existing contract and capacity.
The 16 bootstrap objects are not added to the ordinary admission claim.

## Exact scope

There are 16 images: the eight original combinations of pending/nonpending
wait, ANY/exact child PID, and exit/exit_group, plus eight matching high-RAX
cases. The added cases place one of `0x0000000100000000`,
`0x8000000000000000`, `0xffffffff00000000`, or `0x13579bdf00000000` above
the syscall's low 32 bits. The source-bound user fixture issues actual SYSCALL
instructions for wait4, yield, child exit, and parent exit. All raw 64-bit
registers remain in the captured frames. The independent oracle reads the
low 32-bit syscall number while retaining the complete raw frame.

The fixture's initial PIT arming condition also reads the low 32-bit wait4
number. Its old full 64-bit comparison would leave a successfully returned
high-RAX WNOHANG caller spinning without a timer. The additive template uses
the read-only `cmpl $61,112(%r12)` instruction, and the binder checks its exact
`41 83 7c 24 70 3d` bytes and the normal timer-arm call in both ELF encodings.
It does not overwrite the saved RAX or replace the native syscall decision.

Each image is scheduled on both PC and Q35 for 32 guest executions. A full
runtime PASS requires 240 observed owner entries, comprising 32 initialization,
32 real PIT transfers, and 176 syscall entries. It also requires 112 completed
syscall returns, 208 complete trace rows, 5,701,632 compared trace-capacity
bytes, 40,960 final authority bytes, 786,432 parent/child page bytes, and 128
status-copyout bytes. These are acceptance requirements, not execution counts
claimed by this source document. Filtered runs remain SMOKE.

The positive guest matrix does not exercise x32, unknown syscall numbers,
general usercopy, fork, SMP, resource reclamation, or task-slot reuse. Negative
and unknown-number routing remains a separate ordinary native test. The new
guest preserves the existing fixed mapped status address and bounded two-task
state machine. It does not switch default wait4 or exit, and does not establish
general Linux scheduler or syscall compatibility. Full Linux acceptance stays
HOLD.

## Preservation and evidence

`tools/generate_task_pair_syscall32_guest.py` verifies ten exact original
file hashes and derives nine versioned files. The derived stack checker
changes only the binder import and result schema. Its native analyzer,
32-bit decoder, assembly analyzer, complete `prove` procedure, and original
stack policy are preserved. The policy still requires three times each
measured bound plus 4096 bytes. Boot, fault, syscall, and IRQ reservations
remain 65536, 16384, 262144, and 262144 bytes. Every final linked image receives
its own complete call-graph and physical-stack measurement.

The builder runs the syscall32 native verifier in its original producer
directory. It compares every producer source with the consumer's same file
before and after verification, and retains canonical absolute receipt paths.
It never rebinds a frozen producer report to another source root.

The new binder preserves complete object, boot-relocation, physical-root,
and transport checks and adds the exact PIT arming comparison binding.
The runner preserves the original private QMP pipe
framing, raw UTF-8 custody, hardware parser, bounded instruction interpreter,
and whole-memory comparisons. It waits for the guest's actual HLT before
stopping QEMU and collecting read-only state. No debugger writes, trap-based
completion, deliberate guest faults, protected-memory probes, or instruction
patches are execution mechanisms. A saved replay executes no new guest and
receives no new execution credit.

## Explicit entrypoints

The source gate needs Python and the ordinary repository tools only:

```sh
make -f tools/task_pair_syscall32_guest.mk check-task-pair-syscall32-guest-source
```

Build and observe the full guest matrix from a previously verified syscall32
native report, using fresh output directories:

```sh
make -f tools/task_pair_syscall32_guest.mk build-task-pair-syscall32-guest \
  TASK_PAIR_SYSCALL32_NATIVE_REPORT=/absolute/native/report.json
make -f tools/task_pair_syscall32_guest.mk prepare-task-pair-syscall32-guest-observation
make -f tools/task_pair_syscall32_guest.mk test-task-pair-syscall32-guest \
  QEMU=/absolute/qualified/qemu-wrapper
make -f tools/task_pair_syscall32_guest.mk verify-task-pair-syscall32-guest
```

The images, models, and guest reports each bind their source closure and
retain raw command results. Source checks and model preparation have zero
native-subject and guest executions. Only a successful full runtime report
can qualify this bounded additive guest. The source workflow alone cannot
provide that qualification.
