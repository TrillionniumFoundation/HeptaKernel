# Bounded guest PIT no-runnable handoff (HOLD)

This separately compiled fixture extends the two-stack IRQ0 scheduler
qualification. Four actual, acknowledged PIT/PIC interrupts produce:

| Tick | Expected HIA selection | Observed return |
| --- | --- | --- |
| 1 | B due, A blocked | B continuation on its own stack |
| 2 | A blocked with deadline 3, B done | Original idle IRET frame |
| 3 | A due, B done | A continuation on its own stack |
| 4 | Both done | Original idle IRET frame |

The no-runnable path must preserve the verified RIP/CS/RFLAGS frame, return
to the idle continuation, mark that tick exactly, and leave the dispatch
count unchanged. The idle observer independently checks dispatch progress
after every IRQ and the final exact idle mask. The fixture retains hardware
PIC in-service and EOI verification, as well as the separate task stack
and deadline checks inherited from the dispatch probe.

PC and Q35 each require the exact success exit and serial marker. The early
control independently compiles a HIA selector with an early A threshold;
the actual guest rejects dispatching A at tick two. The dropped idle-accounting
control retains hardware service and selector but omits idle bookkeeping,
which the IRET-returned idle observer rejects. Both require distinct markers.

```sh
make -j3 test-guest-pit-idle-queue HEPTA_COMPILER=/path/to/native-compiler
```

Qualification only: one CPU, fixed tasks, no CPL3 wake, preemption, SMP,
runnable queue implementation, sustained scheduling or Linux promotion.
