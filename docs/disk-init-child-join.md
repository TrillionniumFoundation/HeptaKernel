# Join a disk-init child through its shared TID word

A [user task](../tests/fixtures/disk_init_child_join.S) calls
`clone(0x1250f00, 0x40007ff0, 0, 0x600000, 0)` with the x86-64
register order. The flags extend the [shared pair](disk-init-clone-pair.md)
by `CLONE_CHILD_SETTID` (0x01000000) and `CLONE_CHILD_CLEARTID`
(0x00200000), checked against the build host's `linux/sched.h`.
The parent returns 2 and the child returns zero on the reserved second
stack. They share PID 1 and the same four-byte TID word.

## Publication and exit

The [creation path](../src/disk_init_child_clone_v1.inc.hepta) accepts
only the complete flag set, the designated stack and the exact child
pointer. It reuses the empty-workspace and copied-frame checks for
the first pair. Word 283 records the child pointer until exit.
A [typed adapter](../src/disk_init_child_tid_v1.inc.hepta) receives
a distinct result for publication and another for clearing. It writes
only offsets zero through three of the validated 4 KiB view.
The initial store occurs before either task returns. Linux's child
store need only finish before the child returns to userspace, so this
test does not explore all parent-side ordering possibilities.

After the 35th timer delivery, the parent compares the word with 2
using `FUTEX_WAIT_PRIVATE`. A mismatch returns `-EAGAIN` with both
tickets intact. On a match, the parent sleeps and the child resumes.
The child invokes `exit` alone. The [scheduler](../src/disk_init_child_exit_v1.inc.hepta)
checks the waiting and running generations, both frames, the shared
word receipt and the still-live process record. It readies the parent
once, retires the child, restores the parent and consumes the
registration. The adapter then clears all four bytes before returning
to the parent. These actions run serially in the same kernel entry.

The parent requires a successful wait, zero in the word and the
unchanged adjacent sentinel. It checks its process and thread IDs
before calling `exit_group(42)`. The retired child is never selected
again. The final workspace records both terminal tickets and the low
eight bits of the child's separate exit status.

## Checks

The [host fixture](../tests/fixtures/disk_init_child_join.c) drives
the real compiled scheduler and adapter with 256 initial byte values.
It supplies the scheduler state normally reached after 35 ticks.
Every trial checks the complete copy page after setting and clearing,
a comparison mismatch, both saved returns and the process record.
The 12,385 refusals include malformed arguments, occupied workspaces,
a short view, altered state and repeated exits. The stale-exit check
places a new nonzero value in the word and requires it to survive.

The [guest campaign](../tests/test_disk_init_child_join.py) ran all
68 earlier disks and three additional workloads on PC and Q35. One
first supplies an invalid child address, checks `-EINVAL` and retries.
Another first supplies the wrong expected value and checks `-EAGAIN`.
Exit arguments of 17, 255 and 513 leave child codes of 17, 255 and 1.
All six new guests reach the surviving parent's group exit. Across all
74 launches, raw and packed replay confirmed 3,048 PIT deliveries,
1,552 context switches and 2,458 rejected alterations.

Linked analysis reaches 981 entries. The IRQ path uses at most 17,352
bytes, leaving 244,792. The scheduler needs 22,600 bytes. The bridge
requires 58,856, leaving 203,288.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_child_join.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-child-join-20261226 --replay
"$@" --qemu "$QEMU" --output build/child-join
"$@" --output build/child-join --replay --pack build/child-join-pack
"$@" --output build/child-join-pack --replay
```

The image has one CPU and a single child. This profile models a
private wait on one shared page with a fixed caller and an already
parked parent. It does not handle an exit before the wait, concurrent
observers, multiple waiters, TLS or a general TID allocator. It leaves
the default image untouched.
