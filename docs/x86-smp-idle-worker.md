# Wake a halted AP from a user timer

The [four-CPU test](../tests/test_x86_smp_idle_worker.py) connects a
sleeping kernel worker to two independent user-mode schedulers. It
branches from [the weighted migration guest](x86-smp-user-migrate.md).
Each AP uses its own ready tickets, deadline and timer. The wake event
has no barrier between AP1 and AP2. AP3 can receive work while those
processors continue executing their user jobs.

## Ownership transitions

* AP3 retains the previous pool's IDT and vector 0x33. It redirects GS
  to a private callback descriptor, starts a kernel worker on its own
  16 KiB stack and returns to the controller. The [worker controller](../src/x86_smp_idle_worker_v1.inc.hepta)
  uses the HIA stack update function to save the actual suspended SP,
  prepares the wait bit and releases generation 2. A repeated save and
  a claim while blocked must fail.
* All CPUs complete the existing startup check. AP3 then executes the
  adjacent STI, HLT and CLI in the [fixture](../tests/fixtures/x86_smp_idle_worker.S).
  Its interruptible idle site has no polling loop. An already pending
  interrupt can also wake the processor at this boundary.
* On AP1's seventh CPL3 timer delivery, the [sender](../src/x86_smp_idle_dispatch_v1.inc.hepta)
  verifies the blocked word and saved-generation receipt, unblocks it,
  publishes the runnable word and issues one directed xAPIC IPI. It
  checks ICR acceptance and returns without waiting for AP3. Wrong
  routes, a wrong wake mask and a duplicate wake must fail.
* AP3 checks the active physical CPU, ISR, GS, stack and message. It
  claims generation 3 and selects the recorded SP inside the HIA
  interrupt callback. A duplicate claim, stale ticket and wrong CPU
  cannot select another stack. The callback writes EOI, checks ISR
  clearance and returns the original idle frame. The controller switches
  to the selected stack using the existing HIA context-switch primitive.
  The worker observes its preserved R12 and stack, then switches back.
* AP3 retires the ticket off the worker stack, checks that repeat
  retirement, wake and claim fail, and restores the previous GS base.
  The retired workspace and worker stack remain available for inspection.

The test verifies the linked STI/HLT/CLI bytes and the unique numbered
QEMU interrupt at the instruction after HLT. It matches the full 160-byte
raw interrupt frame to the logged registers, including RF in the saved
flags. It checks the seven-word inactive worker frame, task table,
72-byte stack high-water mark and low canary. No elapsed idle duration
is inferred. After checking global order, it projects out the independent
AP3 delivery, renumbers the remaining suffix and reuses the previous
kernel, user, exit, page-release and migration oracles. Original logs
remain unchanged.

## Recorded observations

Three fresh runs on each of PC and Q35 produced 1,590 CPL3 timer
observations, 768 user owner changes, six directed AP3 wakes,
24 worker switches and six terminal retirements. In every run the
AP3 interrupt followed the sending AP's seventh timer delivery by
one or two global event numbers. The test rejected 1,056 changes
to the extra captured workspace and guard across both boards.
Each boot produced 644,720 bytes of state and an interrupt log.
Both raw and packed replay rebuilt the same images and passed.

## Bounds and scope

| CPU | Callback bytes | Total with gate and interrupted depth | Remaining stack |
| --- | ---: | ---: | ---: |
| AP1 | 9,784 | 9,944 | 55,592 |
| AP2 | 8,760 | 8,920 | 56,616 |
| AP3 | 8,184 | 8,360 | 57,048 |

AP3 reserves 128 bytes for a guard and uses 16 bytes above the interrupted
stack. The bounds cover native direct calls, return addresses and the
160-byte interrupt frame. The numbers concern this phase only.

This profile runs the earlier boot, startup barriers and subsequent
kernel migrations. The AP1 and AP2 user tasks stay on their own CPUs
throughout. The separate reciprocal user migration experiment still has
its own paired barriers. Here one AP wakes one kernel worker once.
Arbitrary routing, repeated idle work, user address-space transfer
to a halted CPU and the default disk boot path are outside this profile.

## Reproduction

Use the pinned binaries and environment described by the
[weighted migration test](x86-smp-user-migrate.md). Set HIA_DISJOINT
to the disjoint numeric compiler. Adjust the artifact paths below to
your local toolchain.

```sh
python3 -IB tests/test_x86_smp_idle_worker.py --compiler ../toolchain/compiler --qemu ../toolchain/qemu --switch-object ../taskctx/switch-task.o --clock-gate ../irqclock/clock-entry.o --gate ../dualgate/irq-switch.o --entry ../dualgate/user-frame.o \
  --output validation/x86-smp-idle-worker-20261226 --replay
```

Use a fresh output path and omit `--replay` for new launches. Replay
the raw directory with `--pack PATH` to create a separate packed record.
