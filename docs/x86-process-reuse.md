# Repeated live fork and wait on one CPU

The process guest now runs three successive children on the same second
scheduling slot. Each child has a new PID. The first is preempted on IRQ0
and the later children run after the parent enters a blocking wait. Only
the parent exists at initial entry.

The HIA fork path checks both the owner-free retired ticket and the consumed
wait record before reusing a slot. It refuses a live occupant, an
uncollected exit, an invalid slot tag and an exhausted generation. The
scheduler retains the generation on publication, then increments it on
claim. User-visible PIDs advance separately from the slot number. The
dispatcher uses the PID for getpid, gettid and wait selection.

Two further forks overwrite both 4 KiB child pages and the saved frame.
The parent and child compare a data word and a stack word before writing
different values at identical virtual addresses. Each new parent wait for
the previous PID must return ECHILD. A second fork while the current slot
is occupied returns EAGAIN. Positive traces check the complete register
images, task tickets, private pages and all 30 syscall records. Every
positive boot includes 62 timer interrupts, 70 changes of CR3 and three
successful collections. Linux independently checks the exit codes 37, 44
and 51, private pages and refusal to reap twice.

```bash
python3 -ISB tests/test_x86_process_reuse.py \
    --compiler "$COMPILER" --gate "$GATES/irq-switch.o" \
    --entry "$GATES/user-frame.o" --syscall "$GATES/syscall-capture.o" \
    --qemu "$QEMU" --output validation/x86-process-reuse-20261226 --replay
```

For a fresh run use a new output directory and omit the replay switch.
The fixture permits only a parent and one child at a time and has a bounded
trace. It uses fixed page tables and a fixed status destination. Concurrent
fork on multiple CPUs, arbitrary userspace buffers, COW, signal delivery,
PID namespaces and generalized parent-child trees remain open.
