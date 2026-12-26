# Switching between a parent and child through SYSCALL and IRQ0

Two preconstructed user tasks occupy different page-table roots on one
x86-64 CPU. They share the same virtual code, stack and data addresses.
The data and stacks have separate physical backing. A is modelled as
PID 1, B as PID 2, and both have one thread.

This test composes the HIA ready queue, full user entry, selected IRQ
return, raw SYSCALL capture and the process callback. The only change to
the timer source during composition is a stop tick of 63. The fixture
adds a 64 KiB SYSCALL stack, distinct from the IRQ stack. It loads the
compiled setup routine before entering user mode. Assembly supplies
the initial mappings, GDT, TSS, IDT, the user stimulus and final observer.

## Guest path

1. Each task reads its identity, tests an unknown call, requests a
   nonblocking wait and calls sched_yield. The scheduler saves a user
   frame with a zero return value, changes the ready ticket, switches
   CR3 and returns the peer's frame. The child enables the PIC timer
   line on its first yield.
2. Two non-yielding loops run for 63 PIT interrupts in total. Each updates
   private data, stack and a register counter. The final interrupt masks
   IRQ0 and writes a marker in the child's active address space.
3. B calls exit_group with 0x125. HIA publishes the low eight status bits,
   retires the ticket, selects A and sets the marker in A's mapping.
   The saved result slot for exit_group is zero and is never returned
   to B. A collects status 0x2500 with wait4, then gets ECHILD on a
   second call. The adjacent high word must retain its sentinel.

The trace observer checks every byte of both data tails, both user
stack tails, four supervisor stack guards, all 15 call records, the
63 ready tickets, the interrupted frames, final frame and CR3. The
interrupt log independently binds the active task to its registers and
root on every interrupt. Each fresh run and replay also launches a
Linux child held by a pipe to compare PID/TID relationships, syscall
error codes, yield success and nonblocking collection. The host's
scheduler ordering and numeric PIDs are unspecified.

## Reproduce

Build the three entry terminals with the same pinned Hepta inputs used
by the IRQ clock compiler. Use a new directory for this profile.

```sh
python3 -ISB tools/rebuild_hia_user_preempt.py --syscall \
  --root "$HEPTA" --bridge "$CLOCK/bridge-compiler" --output "$MIXED"
python3 -ISB tests/test_x86_process.py --compiler "$KERNEL" --qemu "$QEMU" \
  --gate "$MIXED/irq-switch.o" --entry "$MIXED/user-frame.o" \
  --syscall "$MIXED/syscall-capture.o" \
  --output validation/x86-process-20261226 --replay
```

For fresh launches, omit `--replay` and choose an absent output directory.
The 24 positive launches cover PC and Q35 with three icount shifts and
four repetitions. The four refusals exercise short arenas and aliased
roots. Controls change 5,438 captured words and 144 interrupt logs.

## Limits

The topology, IDs, yield order, child exit and wait target are fixed.
Only this WNOHANG subset with null rusage and a known aligned status
cell or null pointer is modelled. This private cell permits the
read-modify-write used in the test. Arbitrary user pointers, general
wait queues, signals, cloning, reparenting, file inheritance, resource
teardown, FPU state, multi-CPU process execution and integration with
disk-init remain open. Full Linux acceptance remains HOLD.
