# Thread identity and one-thread exit in disk init

The [guest test](../tests/test_disk_init_thread_exit.py) runs a fixed pair of
CPL3 jobs in PID 1. Both share one address space. After the PIT scheduling
phase, A calls `getpid`, `gettid` and `sched_yield`. B calls `getpid` and
`gettid`, then uses the x86-64 raw `exit` syscall. A must return from its
saved yield frame, read both identifiers again, and execute `exit_group`.
The disk program traps if any identifier is wrong, if the saved stack
counter has disappeared, or if the exiting task returns to userspace.

| Context | PID | TID | Running ticket |
| --- | ---: | ---: | --- |
| A before yield | 1 | 1 | `0x0a010100` |
| B after yield | 1 | 2 | `0x0a010200` |
| A after B leaves | 1 | 1 | `0x0b010100` |

## Dispatch

The [route fragment](../src/disk_init_thread_route_v1.inc.hepta) extends
the [typed adapter](disk-init-native-yield.md) with a decision before the
original process bridge. It uses 2^32 as a pass-through token, outside the
range of a widened unsigned 32-bit status. The controller handles the
fixture's identity queries and B's single-thread exit at this point.
The ordinary path runs the original bridge and then dispatches the result.
The final group exit must reach the original process cleanup first.

[HIA code](../src/disk_init_thread_exit_v1.inc.hepta) checks the timer
phase, owner, peer state, active marker, stack and instruction address.
The TID comes from the held task slot. Each successful query records the
exact ticket. Before retirement the controller checks both query receipts,
the process record and A's suspended yield frame. A rejected identity or
single-thread exit preserves the active ready pair. Retirement uses the
existing generation checks and a second release must fail. The ready-set
search wraps from the requested index, so the controller first claims the
survivor and only then checks that another scan finds no selectable job.
A pilot that scanned before the survivor claim selected the survivor too
early and stopped with status 22. The corrected run and both replay modes
use the same pinned image.

The second ticket remains retired while A calls the real process bridge
again for `getpid`. The final group exit checks cleanup and retires A.
The two status pairs are 17 and 42, then 0x234 and 11. Only the low byte
of the thread status is recorded, which gives 0x34 in the second case.

## Verification

The host fixture links the same HIA adapter and scheduler at the required
data addresses and substitutes only the process bridge. It exercises six
thread lifetimes, 26 mutated inputs, two frame bounds and twelve stale
requests. It checks the frame, ready set and process record byte for byte
on the refusal paths. This test executes the numeric path with no timer
or hardware calls.

The linked guest runs the real bridge and scheduling paths on PC and Q35.
Each machine exercises the two status pairs, a changed B tag on the identity
query, a changed B tag on single-thread exit, and all five earlier disk
images. On the two refusal paths the checker requires diagnostic 22 and an
unchanged process record. It also verifies the complete saved task area,
the terminal frame, all timer observations and the original QMP journal.
Eighteen cold boots produced 568 user timer deliveries, 256 timer switches,
14 voluntary switches, four returns to the survivor on thread exit, 18
successful identity queries, eight group exits and 16 retired tickets.
Raw and packed replay each rejected 342 altered observations.

The linked call analysis covers 957 entries. The timer path reaches 12,760
bytes, the scheduler branch 10,584 bytes and the process bridge 57,448 bytes.
The IRQ and syscall stacks retain 249,384 and 204,696 bytes respectively.

Use the pinned inputs and tools from the [typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_thread_exit.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-thread-exit-20261226 --replay
"$@" --qemu "$QEMU" --output build/thread-exit
"$@" --output build/thread-exit --replay --pack build/thread-exit-pack
"$@" --output build/thread-exit-pack --replay
```

The policy is specific to the declared ELF instruction sites, the two
stacks, a fixed CPU and the observed generations. It supports B exiting
while A waits at a yield, followed by A exiting the group. The static
markers identify fixture events. They do not establish authority. The
experiment keeps both stacks and does not implement dynamic clone, a
general TID allocator, independent address spaces, signal delivery,
arbitrary exit ordering or default boot replacement.
