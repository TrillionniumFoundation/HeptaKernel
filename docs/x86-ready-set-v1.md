# x86 ready set and wake transitions

The [HIA implementation](../src/x86_ready_set_v1.hepta) covers 64 fixed
task slots. It is a runnable-task selection primitive. It does not save
registers, restore a stack, send reschedule IPIs or implement Linux's
multiple scheduling classes. The caller serializes selection on each CPU,
keeps the mapping alive and supplies one current owner per task.

The reference is Linux 7.3.4 at
[7595a62](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The state subset follows `include/linux/sched.h`. The transition tests
use the wake mask distinction in `wake_up_process` and `wake_up_state`
and the running-task case of `try_to_wake_up` in `kernel/sched/core.c`.
This bounded table uses a single locked transition in place of Linux's
task and runqueue locks. It has its own private layout.

## Storage and ABI

Use 512 zeroed bytes at an 8-byte aligned kernel address in ordinary
write-back RAM. Each task word holds state in bits 0 through 7, task ID
in 8 through 15, CPU plus one in 16 through 23 and a generation in 24
through 62. Bit 63 remains zero. Running, interruptible, uninterruptible
and dead are encoded as 0, 1, 2 and 128. A zero word is unassigned.
A running task with a zero owner is eligible for selection.

| Entry | Arguments following base and size | Result |
| --- | --- | --- |
| f0 | Task ID 1 through 64 | One when admitted for the first time |
| f1 | Task ID and mask 1, 2 or 3 | One when a matching sleep bit is cleared |
| f2 | CPU 0 through 63 and first task ID to inspect | A positive owner ticket or zero for retry |
| f3 | Owner ticket and operation | One when the requested transition succeeds |

A ticket records the slot, CPU and exact dispatch generation. A stale
owner cannot complete a later selection. Generation exhaustion returns
EOVERFLOW. Invalid arguments return EINVAL. An inconsistent runnable ID
or missing generation returns EIO. The caller must stop using a damaged
table. A zero return from a scan under contention is inconclusive.

On the owning CPU, f3 with operation 1 or 2 publishes a sleep intent.
Operation 3 drops ownership, retaining the current state. It also yields
a running task. Operation 128 permanently retires the slot. No concurrent
reinitialization or PID reuse is supported.

If the waker wins first, the switch observes a running task or retries
against its cleared sleep state. If the switch wins, the waker may
retry once against that same generation without a CPU owner. A later
dispatch changes the generation and cannot inherit this delayed update.
The handoff assumes one switcher per ticket. It requires the caller to
check its blocking condition after publishing the sleep intent.

## Host verification

```sh
python3 -I -S -B tests/test_x86_ready_set.py --compiler "$K" --rounds 600000
```

The [receipt](../validation/x86-ready-set-20261226/race.json) includes
100,000 model-driven steps and a separate two-thread campaign. Each race
requires one owner, one matching wake, zero duplicate wakes, correct
generation advancement and a runnable final state. The three timing
patterns run equally often. The number of wins per CPU varies.

## Four-CPU guest handoff

```sh
python3 -I -S -B tests/test_x86_smp_exchange.py --compiler "$K" --qemu "$Q" \
  --output validation/x86-smp-ready-20261226 --ready-set --replay
```

For fresh boots choose a new output directory and omit `--replay`.
The guest links the same five ready-set functions used on the host.
CPUs 0 and 1 share one task record. CPUs 2 and 3 share another. Each
pair checks 2,048 dispatch generations, including mismatched masks,
matched wakes, duplicate wake rejection and refusal of a stale owner.
The host checks the entire shared area including padding, owner tickets,
generation and final task words. Every successful case must finish
both pairs.

The [44 boots](../validation/x86-smp-ready-20261226/summary.json) on
PC and Q35 include four refusal controls. The other forty contain
163,840 dispatches and 163,840 matching wakes in total. These fixed
CPU roles run with interrupts disabled under multithreaded TCG.
A handoff changes the task record. Saving and restoring execution
contexts, timer preemption and general CPU placement remain open.
