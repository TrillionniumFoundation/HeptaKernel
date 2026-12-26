# Fork a CPL3 task on a live syscall

Run the single-vCPU native gate build described in
[x86-process-v1](x86-process-v1.md). Use the same pinned compiler, three
objects and QEMU wrapper. A clean example from the checkout is

```sh
python3 -ISB tests/test_x86_process_fork.py \
  --compiler ../toolchain/compiler --gate ../mixedgate/irq-switch.o \
  --entry ../mixedgate/user-frame.o --syscall ../mixedgate/syscall-capture.o \
  --qemu ../toolchain/qemu --output ../new-fork-captures
```

Add `--replay` and use `validation/x86-process-fork-20261226` for the
committed run. Replay also recompiles the HIA object twice, links all
three images, compares their identities and runs the Linux reference.

## Execution

The loader provisions two page-table roots but starts only task 1.
User code fills all 8 KiB of writable data and stack with a sentinel.
On x86-64 syscall 57 the HIA dispatcher copies those pages and the 20
saved frame words to the reserved child slot. It sets the child return
register to zero before publishing the second ready ticket. The parent
receives 2, checks the sentinel, then overwrites both pages before its
first yield. The child checks the inherited sentinel after that overwrite,
checks the inherited stack pointer and preserved registers, and writes
its own pattern. Repeated fork attempts return `-EAGAIN` under the
two-task limit. Each successful capture includes both full physical
page pairs, register frames, the call log, queue generations and guards.

Both tasks execute real SYSCALL instructions at CPL3. The first IRQ0
at icount shift 3 hits the parent's return from sched_yield before its
first counter increment. The checker requires that exact return PC,
flags and register set for the first event at this shift. It checks
subsequent progress against the corresponding CR3 and instruction
offset. The final exit_group switches back to the waiting parent.
wait4 consumes the child once, writes four bytes of status and then
returns `-ECHILD`. A live Linux fork/pipe/waitid/wait4 reference checks
the observable process identity, yield, live wait, exit and reap results.

## Coverage and limits

PC and Q35 each run four repetitions at three clock shifts and two
refusal cases (short extent and aliased roots). The 24 positive boots
record 432 calls, 1,512 hardware IRQ0 events, 1,584 switches, and 24
reaps. The checker rejects 17,582 single-word mutations and 144 trace
changes. It compares each reconstructed capture byte for byte.

The two writable pages use eager copying into fixed zeroed memory.
There is one parent, one generation of a child, no PID recycling and
no allocation recovery after an invalid destination. The handler runs
serially on one CPU. The test does not exercise file table inheritance,
general address spaces, copy-on-write, signals, clone flags, blocking
wait, SMP process creation or the disk-init workload. Full Linux
acceptance remains on hold.
