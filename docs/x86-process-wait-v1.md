# Blocking wait across two page-table roots

This extension of [the fork test](x86-process-fork-v1.md) uses the same
pinned native kernel compiler and entry objects. From the checkout run

```sh
python3 -ISB tests/test_x86_process_wait.py \
  --compiler ../toolchain/compiler --gate ../mixedgate/irq-switch.o \
  --entry ../mixedgate/user-frame.o --syscall ../mixedgate/syscall-capture.o \
  --qemu ../toolchain/qemu --output ../new-blocking-captures
```

For the published captures use `--replay` with
`--output validation/x86-process-wait-20261226`.

The parent calls wait4 with a live child and WNOHANG, then yields. IRQ0
preempts the two user loops 62 times. The timer stops on the parent
so it can enter syscall 61 again with options zero while the child is
still alive. This time the HIA dispatcher prepares an interruptible
sleep, copies the parent syscall frame, drops its CPU ownership and
dispatches the child. The internal deferred result never reaches user
mode. The child receives permission to exit only after the saved parent
ticket matches the parked generation.

On exit the child publishes the masked status. A first wake succeeds
and a second must fail. The ticket recorded at the child's root changes
from 0x22000101 to 0x22000100. The scheduler claims the parent again at
0x23010100. After switching back to the parent's CR3 the continuation
checks the saved syscall number, collects the status into the parent's
mapping and writes the child PID to the saved RAX. A subsequent wait
observes ECHILD. The Linux comparison uses a pipe to keep the child live
for WNOHANG and raw wait4 with options zero for collection.

The archive covers 24 successful boots and four pre-entry refusals on
PC and Q35. There are 1,488 timer interrupts and 1,584 switches including
two yields, sleep and exit per positive run. The checker reconstructs
the complete saved frame and both writable page pairs, verifies 432
system calls and rejects 17,582 changed capture words and 144 altered
traces. The original fork and pre-created pair archives retain their
own 63-tick schedules.

The guest uses a preallocated two-task queue, one CPU, one status address,
one child and an ordered child exit. The timer marker coordinates the
exercise. Signal interruption, arbitrary user buffers, resource usage,
multiple waiters and exit-before-sleep races are outside this fixture.
The execution is separate from the disk profile. Full Linux acceptance
remains on hold.
