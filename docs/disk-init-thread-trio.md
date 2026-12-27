# Three live threads on separate disk-init stacks

The [clone series](disk-init-clone-series.md) reuses a single child stack.
This [user fixture](../tests/fixtures/disk_init_thread_trio.S) creates
another child while the first child is still runnable. Threads 1, 2
and 3 share one page table. They start with stack pointers at
`0x40006ff0`, `0x40007ff0` and `0x40005ff0`. One case first attempts
to reuse thread 2's stack. It requires `-EINVAL`, then repeats the call
with the third stack.

The [HIA scheduler](../src/disk_init_thread_trio_v1.inc.hepta) keeps the
first 2,304 bytes of task storage at the prior addresses. It reserves
256 more bytes for the third frame and scheduling state. Initial
admission checks the occupied slots, the new stack and the inactive
worker. It copies the parent frame and returns 3 to the parent and 0
to the new child. The first child retains its prior PIT continuation.

The unequal-weight pair runs for 35 PIT deliveries. After the second
clone the three threads cooperate on one CPU. Each turn starts with
`gettid`. Every thread checks its own ID and the shared progress count,
increments the count and writes its local iteration on its stack.
The scheduler matches the receipt to the current owner and validates
the next saved frame before `sched_yield` hands off the ticket.
The last pass ends with separate `exit` calls from both children.
The survivor checks the three stack values and executes
`exit_group(42)`. The ready table must then have three retired slots
and no runnable task.

## Evidence

The [host test](../tests/fixtures/disk_init_thread_trio.c) calls the
native typed adapter and the HIA scheduler for all one through eight
rounds. It checks 108 handoffs, 116 ID replies and 16 exits. It also
checks 13,268 rejected inputs for changes to the request, task table
and process record. Only the final process bridge is a stub in this
host test. The guest runs the real process bridge.

The [guest test](../tests/test_disk_init_thread_trio.py) runs three new
disks on PC and Q35 and checks all 86 older boots in the same image.
The six new boots cover one, two and four rounds with 42 handoffs
between the three threads. Replay reconstructs the first two live
counters from the interrupted register sets, checks all 320 task
words, then compares process and final syscall records. The full suite
observed 3,690 IRQ deliveries and 2,186 switches. It rejected 4,528
modified observations. The IRQ and syscall static stack bounds are
18,008 and 59,016 bytes respectively.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_thread_trio.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-thread-trio-20261226 --replay
"$@" --qemu "$QEMU" --output build/thread-trio
"$@" --output build/thread-trio --replay --pack build/thread-trio-pack
"$@" --output build/thread-trio-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
The test profile has fixed call sites, stack addresses and thread IDs.
The three-way phase uses cooperative rotation. The default boot profile,
general Linux clone semantics, timer scheduling of the third task and
multi-CPU execution remain outside this result.
