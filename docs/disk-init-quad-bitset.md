# Select private futex waiters by bitset

The [two-waiter process](disk-init-quad-futex.md) can now use
FUTEX_WAIT_BITSET_PRIVATE and FUTEX_WAKE_BITSET_PRIVATE. The Linux
UAPI values for these operations are 137 and 138. Each caller
passes a 32-bit mask in R9. The [user fixture](../tests/fixtures/disk_init_quad_bitset.S)
checks ordinary wake counts, its saved mask, a high-bit mask and
-EINVAL for zero masks before retrying.

The [HIA selector](../src/disk_init_quad_bitset_v1.inc.hepta)
visits the first waiter and then the second. It consumes quota only
for a slot that is still waiting and shares at least one set bit
with the wake mask. The third thread can therefore wake neither
waiter, just the leader, just its sibling, or both. An overlap with
both at quota one selects the leader. The fourth thread drains
the remaining queue using all bits and quota two.

The [composer](../tools/compose_disk_init_quad_bitset.py) keeps
the existing timespec and ordinary wait paths. Word 107 stays
zero while bitset operations are active. Words 108 and 109 contain
the wait masks. Words 110 and 111 each hold a wake quota in the
upper 32 bits and a mask in the lower 32 bits. Separate queue
receipts retain the tickets and wake counts. After the first wake
HIA rereads both slot entries and records their two WAIT bits in
word 106 with bit 2 set. Replay checks this intermediate state even
when either selection would have produced the same return count.

## Evidence

The [host driver](../tests/fixtures/disk_init_quad_bitset.c)
compares HIA with an independent scan for all 648 combinations
of six masks for each of the waiters and the first wake, with
three quotas. It checks every slot after each operation.

| First wake | Trials |
| --- | ---: |
| Neither waiter | 72 |
| Only the first waiter | 228 |
| Only the second waiter | 108 |
| Both waiters | 240 |

The host runs check 1,296 successful waits, 1,296 comparison
failures, 2,592 zero masks, 7,776 handoffs and 1,454,184 rejected
operations. Cases include malformed stored fields, mixed call
types, repeated notifications, over-wide masks and insufficient
capacity to finish the final drain.

The [guest test](../tests/test_disk_init_quad_bitset.py)
runs six programs on each of PC and Q35. The programs exercise all
four selections and test FIFO order at quota one. The high-bit
case also retries all four requests after receiving -EINVAL. The
observer checks all 35 PIT deliveries, the complete task table,
the intermediate WAIT receipt and all four retired tickets.

The complete suite covers 178 boots, including the previous 166 cases,
across PC and Q35. It captured 7,748 IRQ0 events and 4,666 switches
and rejected 22,760 modified observations. The static stack bounds
are 25,704 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_bitset.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-bitset-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-bitset
"$@" --output build/quad-bitset --replay --pack build/quad-bitset-pack
"$@" --output build/quad-bitset-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This test exercises one private word on one CPU, two ordered
waiters, positive wake quotas through INT_MAX and one final
draining request. It does not implement timeout or cancellation for
bitset waits, address-based hashing, shared mappings or general
Linux wake ordering. The default boot profile is unchanged.
