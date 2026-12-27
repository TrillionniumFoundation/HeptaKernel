# Bounded wake counts for two waiting threads

[Four cloned user threads](disk-init-thread-quad.md) share one
32-bit word at 0x600000. A second word at 0x600020 records each
thread's progress independently. After the existing pair completes
its PIT phase the [program](../tests/fixtures/disk_init_quad_futex.S)
runs three rounds of four tasks. In the middle round the leader and
first worker issue FUTEX_WAIT_PRIVATE in that order. Both calls
park. The third and fourth threads issue FUTEX_WAKE_PRIVATE. Each
checks its own return before yielding.

The [composer](../tools/compose_disk_init_quad_futex.py) shares
the saved-frame validator with the three-member wait path. The
[HIA queue](../src/disk_init_quad_futex_v1.inc.hepta) uses words
343 through 351 of the existing four-member table. It tracks the
phase, four caller tickets, two wake counts, pending mask and
observed value. Each call checks the phase against the current turn,
the exact active ticket against the latest identity receipt, and
the wait mask against the ready slots. Both waiting frames remain
checked through restoration. When their thread resumes, the saved
return value is zero.

A quota of one makes only the first waiter ready. A quota from
two through 2,147,483,647 makes both ready. The fourth task wakes
any remaining waiter and reports zero when both are ready. Each
comparison uses the typed input from the HIA process adapter.
A mismatch returns -11 without publishing a wait. Repeated
notifications from the same active task are refused.

## Evidence

The [host driver](../tests/fixtures/disk_init_quad_futex.c) exercises
quotas 1, 2, 3, 9, 64 and 2,147,483,647. It compares all four queue
entries at every turn and checks the saved wait registers upon
return. Six runs produce 12 successful waits, 12 mismatches, 12
notifications, five empty wakes, 72 handoffs, 78 identity returns
and 18 individual exits. The 13,446 negative checks cover altered
entries, receipts, next frames, invalid counts and late calls. They
also compare the unchanged table and process state on refusal.

The [guest test](../tests/test_disk_init_quad_futex.py) runs quotas
1, 2 and 9 on PC and Q35. The last program first mismatches both
comparisons, checks -11 in user mode and retries. The six runs
account for ten notifications on the first wake and two on the
second. Each run checks every byte of the 2,816-byte workspace,
the complete terminal frame and all 35 IRQ0 deliveries. An earlier
four-round pilot delivered a 36th interrupt before exit and failed
the fixed trace check. The three-round profile keeps both waits
and the two wake calls within the original cooperative window.

The complete suite covers 150 boots, including the previous 144 cases,
across PC and Q35. It captured 6,744 IRQ0 events and 3,928 switches
and rejected 16,824 modified observations. The static stack bounds
are 21,720 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_futex.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-futex-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-futex
"$@" --output build/quad-futex --replay --pack build/quad-futex-pack
"$@" --output build/quad-futex-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This single-CPU profile admits one fixed word and two ordered waiters
in a specific turn window. It provides no general futex hashing,
unbounded queues, timeout for this pair or cross-CPU wake. The
default boot profile is unchanged.
