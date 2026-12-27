# Two timer sources and a halted AP

The [four-CPU guest](../tests/test_x86_smp_idle_pair.py) extends the
[single worker](x86-smp-idle-worker.md) with a second independent sender.
AP1 and AP2 run the weighted user schedulers and reach their seventh
CPL3 timer delivery independently. Each unblocks a different kernel
worker on AP3 and sends a directed xAPIC interrupt. The sender does not
wait for a peer timer count or for the worker to complete.

| Source | IPI | AP3 ready table | Worker stack | Generation |
| --- | --- | --- | --- | --- |
| AP1 | 0x33 | 0x5a0000 | 0x5a4000 to 0x5a8000 | 2 to 3 |
| AP2 | 0x34 | 0x5b0000 | 0x5b4000 to 0x5b8000 | 2 to 3 |

The [composer](../tools/compose_x86_smp_idle_pair.py) specializes the
existing sender and receiver for each private table and stack. The
[HIA controller](../src/x86_smp_idle_pair_v1.inc.hepta) checks the
existing IDT entry and installs the second vector using the same interrupt
gate. An attempted early removal must fail. AP3 enters the contiguous
STI, HLT and CLI site twice. Each callback verifies the active ISR
bit, CPU, descriptor and frame before claiming the next generation.
After the switch the worker must observe its original stack and distinct
R12 marker. Only off-stack retirement clears the current selection.
The second completed job permits gate removal and GS restoration.

## Back-to-back delivery

An initial PC trial without a task priority change failed with vector
0x34 immediately followed by 0x33. The CPU could enter the callback
again after interrupt return and before the controller executed CLI.
The first job still held the dispatch slot. The rejection produced no
capture and was excluded from successful runs.

The current receiver raises TPR from zero to 0x30 before EOI. This keeps
another interrupt of the same priority class pending while the first
worker runs. On returning off the worker stack with IF clear it reads
TPR and IRR, verifies retirement and reopens delivery. A queued request
can then wake the next HLT. The checker accepts a pending bit only for
the other job before the first reopening. It requires a zero pending
word after both jobs. This test does not measure idle time.

Both interrupt records must follow their own timer triggers. The
checker derives service order from the globally numbered QEMU events
and compares both completed worker receipts in that order. It checks
the 160-byte IRQ frames against the logged registers, the 56-byte
inactive frames, stack watermarks, canaries, refusal paths and all
remaining workspace bytes. The original single worker image must
rebuild first.

## Stack bounds

| CPU | Callback bytes | Maximum in this phase | Remaining stack |
| --- | ---: | ---: | ---: |
| AP1 | 9,784 | 9,944 | 55,592 |
| AP2 | 9,800 | 9,960 | 55,576 |
| AP3 | 9,720 | 9,896 | 55,512 |

AP3 reserves a 128-byte guard. Its interrupted stack has a depth of
16 bytes before the 160-byte hardware and register frame. The bound
includes direct calls in the native HIA object. The two additional
worker stacks each used 72 bytes.

## Results and reproduction

Three fresh boots on each of PC and Q35 produced 12 post-HLT
deliveries, 12 resumed and retired kernel workers, 48 worker switches
and 1,590 CPL3 timer observations. The receiver serviced AP1 first in
two boots and AP2 first in four. In five runs IRR showed the other
request still pending before the receiver reopened delivery. A total
of 2,112 changes to the new workspace and guard records were rejected.
Raw and packed replay passed.

Use the pinned tools from the [single-worker run](x86-smp-idle-worker.md)
and set HIA_DISJOINT to the numeric compiler. Change the paths to match
the local toolchain.

```sh
python3 -IB tests/test_x86_smp_idle_pair.py --compiler ../toolchain/compiler --qemu ../toolchain/qemu --switch-object ../taskctx/switch-task.o --clock-gate ../irqclock/clock-entry.o --gate ../dualgate/irq-switch.o --entry ../dualgate/user-frame.o \
  --output validation/x86-smp-idle-pair-20261226 --replay
```

Omit `--replay` and choose a fresh output directory to launch new
guests. A replay of the raw directory accepts `--pack PATH`.

The count of pending interrupts and service order depend on CPU
interleaving. Each lane has one job and one request per boot. This
is a bounded two-vector xAPIC test. It does not handle repeated
requests on one vector, general kernel worker queues, or user thread
migration into the idle processor. The earlier startup and subsequent
kernel transfer barriers remain in place.
