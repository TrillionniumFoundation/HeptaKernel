# Four cooperative threads under one disk-init process

The [program](../tests/fixtures/disk_init_thread_quad.S) extends the
[three-thread process](disk-init-thread-trio.md) with one more clone
before its first cooperative handoff. The fourth thread starts on
`0x40004ff0` in the high end of the existing data page. The data at
its low end is reserved for the initial ELF segment. Each worker
checks its own stack pointer. Every member checks the shared sequence
word against its own iteration and the actual return from `gettid`.

## Admission and dispatch

The [HIA code](../src/disk_init_thread_quad_v1.inc.hepta) checks
that the leader still owns its original ticket, both earlier workers
have valid saved frames and the fourth frame and history are unused.
An overlapping stack returns `-EINVAL` to the leader. A successful
clone preserves the leader's return PC, places zero in the child's
return slot and gives the leader the fourth TID.

The [composer](../tools/compose_disk_init_thread_quad.py) uses the
recorded group size for identity, round limits and dispatch. For a
four-member group, each syscall checks all four entries against the
turn, each initial generation, prior releases and worker exit codes.
The first switch to each new child checks its original clone return.
Subsequent switches check the saved yield position. Each worker exits
individually on the final round. The leader ends the group after the
last handoff back to its stack.

The linker reserves 256 additional bytes at `0x4d2100`, within the
previously rounded final kernel page. The first 160 bytes hold the
fourth register frame. Words 340 and 342 of the full area hold the
last released fourth ticket and individual exit code. Word 341 and
words 343 through 351 remain zero. The linked end remains `0x4d3000`.

## Evidence

The [host test](../tests/fixtures/disk_init_thread_quad.c) links the
native HIA adapter and scheduler, supplying a host process-exit bridge.
It runs every round budget from 1 through 8, checking 144 handoffs,
152 identity results, 24 individual exits and 20,344 refused requests.
The checks include stale generations, overlapping stacks, a duplicate
admission and altered saved frames.

The [guest test](../tests/test_disk_init_thread_quad.py) uses one,
four and two rounds on each of PC and Q35. The two-round case first
requests the third worker's stack for the fourth task, then retries
with a distinct stack. The six runs check 56 four-way handoffs, 62
identity returns, 18 individual exits and all 2,816 task bytes.

The complete suite covers 130 boots, including the previous 124 cases,
across PC and Q35. It captured 5,722 IRQ0 events and 3,300 switches
and rejected 12,262 modified observations. The static stack bounds
are 21,464 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_thread_quad.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-thread-quad-20261226 --replay
"$@" --qemu "$QEMU" --output build/thread-quad
"$@" --output build/thread-quad --replay --pack build/thread-quad-pack
"$@" --output build/thread-quad-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
The initial pair still runs under the PIT. The four-way portion is
cooperative and uses fixed slots in one process on one CPU. This
does not provide dynamic user stack allocation, guard pages, task
migration or general clone flags. The default image stays unchanged.
