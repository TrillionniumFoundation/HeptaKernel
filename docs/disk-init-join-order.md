# A shared futex wait before or after child exit

The [disk-init join](disk-init-child-join.md) now also supports
`FUTEX_WAIT` without the private flag. This tests the two serial orders
of a shared wait and a thread exiting with `CLONE_CHILD_CLEARTID`.
All three [user workloads](../tests/fixtures/disk_init_join_order.S)
start with the same actual child, user TID, two stacks and 35 PIT
deliveries. The wait key is the four-byte shared TID at `0x600000`.

| Workload | Parent | Child | Result |
| --- | --- | --- | --- |
| shared | Waits for 2 | Exits with 17 | Parent returns 0 after the word is cleared |
| earlier | Yields and later waits for 2 | Exits with 111 | Parent observes `-EAGAIN` |
| repeated | Yields and later compares 64 times | Exits with 769 | Every comparison returns `-EAGAIN` |

The [HIA dispatcher](../src/disk_init_join_order_v1.inc.hepta)
recognizes the shared operation, the expected value and the sampled
word. For a sleeping parent it reuses the existing compare and park.
Word 287 records that this join used operation 0. The receipt must
agree with the saved operation on exit. A private wait in the previous
profile still uses 128 and leaves this receipt zero. Group exit then
replaces it with 231. Word 111 remains exclusively the timer's last
observed tick on the timed futex path.

For a voluntary yield, the dispatcher invokes the scheduler in the
entry callback after validating the pair. The parent remains ready.
The [exit branch](../src/disk_init_child_unwaited_v1.inc.hepta)
checks the ready parent and all saved frame and receipt fields required
for this path. It can retire the child and select the parent directly.
There is no wake operation, pending key or wake receipt in this case.
The typed adapter consumes the same clear request in both orders.
A later wait at the designated site requires the retired child,
resumed parent and sampled zero. It updates only the syscall return.

The [host checks](../tests/fixtures/disk_init_join_order.c) populate
the state reached after the 35th tick, then call the compiled adapter
and scheduler. They cover 64 waits, 64 early exits, 4,096 late
comparisons and 10,496 rejected inputs. The PIT count is present in
the host mapping because the voluntary handoff also checks the
previous timeout receipts. The observer also delivers a tick after the
handoff and a second tick after the parent resumes. All 256 callbacks
must preserve the live frame and the scheduler state. An earlier test
used word 111 as a shared marker. An extra interrupt in a longer
workload exposed the collision with the timer's own receipt.


The [guest campaign](../tests/test_disk_init_join_order.py) runs each
workload on PC and Q35 together with all 74 previous tests. The four
exit-first runs produced a total of 130 immediate comparisons against
the cleared word. The two wait-first runs retained the sleeping parent's
ticket until notification. All 80 boots were replayed from raw and packed
evidence, accounting for 3,258 interrupts, 1,660 task switches and 2,752
rejected observation changes.

The linked analysis reaches 984 entries. The interrupt bound is
17,352 bytes with 244,792 free. Scheduling requires 27,256 bytes,
and the bridge requires 58,856 with 203,288 free.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_join_order.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-join-order-20261226 --replay
"$@" --qemu "$QEMU" --output build/join-order
"$@" --output build/join-order --replay --pack build/join-order-pack
"$@" --output build/join-order-pack --replay
```

The published pack uses [portable command paths](disk-init-scheduler-captures.md).
This single-CPU image exercises the two event orders on one child,
one aligned word and fixed syscall sites. It does not implement a
shared futex table across unrelated address spaces or concurrent
wake operations on different CPUs. The default boot image is unchanged.
