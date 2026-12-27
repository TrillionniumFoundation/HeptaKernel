# Group exit while two futex waiters are active

The [four-thread queue](disk-init-quad-futex.md) records a wait
for the leader, then a wait for the first worker, then the number
of threads notified by the next worker. The new [user program](../tests/fixtures/disk_init_quad_cancel.S)
issues exit_group during this sequence. It still checks each
thread identity, ordering word, saved stack and wake return before
the exit. A parked thread reaching its return site fails the run.

| Exiting TID | Already notified | Still blocked | Ready siblings |
| ---: | ---: | ---: | ---: |
| 2 | 0 | 1 | 2 |
| 3 | 0 | 2 | 1 |
| 4 | 1 | 1 | 2 |
| 4 | 2 | 0 | 3 |

The [composer](../tools/compose_disk_init_quad_cancel.py) routes
these exits through the existing four-way owner lookup, wait
validation and two-phase process bridge. The [HIA checks](../src/disk_init_quad_cancel_v1.inc.hepta)
admit turns 5, 6 and 7 only with matching queue phases 1, 2 and 3
in the cooperative interval. The clock must still show the 35 PIT
deliveries from the initial pair. The original turn and interrupt
checks remain in place for weighted exits.

Each sibling transition atomically removes WAIT and sets EXIT.
Once all four slots have retired, word 350 clears the pending
mask and word 343 retains the old phase with bit 3 set. The
group record keeps the four original tickets, including any
waiting bits. This separates a successful wake from a cancelled
wait even after all final slots have the same terminal flags.

## Evidence

The [host driver](../tests/fixtures/disk_init_quad_cancel.c) checks
four distinct task tables before and after the process result is
written. It checks 1,317 refusals, including damaged saved wait
frames and repeated process exits. Three valid wake requests run
against a copy of the pre-exit state. The same calls after
retirement must leave the entire task table, frame, process and
clock unchanged.

The [guest test](../tests/test_disk_init_quad_cancel.py) exercises
all four cases on PC and Q35, for eight cancellations, six
notifications before exit and 24 sibling retirements. It rebuilds
the 2,816-byte workspace from the two initial live register counters,
the handoff order and the wake quota. It checks all terminal entries,
wait frames, the exit packet and the final CPU state.

The complete suite covers 158 boots, including the previous 150 cases,
across PC and Q35. It captured 7,024 IRQ0 events and 4,106 switches
and rejected 18,520 modified observations. The static stack bounds
are 21,720 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_cancel.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-cancel-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-cancel
"$@" --output build/quad-cancel --replay --pack build/quad-cancel-pack
"$@" --output build/quad-cancel-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
These cases run on one CPU without simultaneous queue modification.
The original saved frames and wait receipts remain available for
observation. This path covers neither memory reclamation nor reuse
of a task ID. The default boot profile is unchanged.
