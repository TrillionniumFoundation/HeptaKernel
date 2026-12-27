# Wake an idle AP based on actual user service

The [guest](../tests/test_x86_smp_idle_service.py) starts two pairs of
weighted CPL3 tasks on AP1 and AP2. The seventh local timer event still
wakes a sleeping task on each source CPU. A separate [HIA service check](../src/x86_smp_idle_service_v1.inc.hepta)
requests an idle worker when the nice +10 task on that CPU has actually
run for twelve local timer intervals. A local wake no longer sends an IPI.

The [composer](../tools/compose_x86_smp_idle_service.py) binds this check
after each successful accounting and local wait operation. It keeps the
[coalescing receiver](x86-smp-idle-drain.md), its HIA code, user programs,
handoff code and assembly harness byte identical. Only the two sender
bodies and the bindings of their startup and callback symbols change.

| Sender | Nice +10 slot | Service counts at release, A and B | Local interrupt | Switch count |
| --- | --- | --- | ---: | ---: |
| AP1 | B | 19 and 12 | 31 | 14 |
| AP2 | A | 12 and 39 | 51 | 23 |

## Crossing the threshold

The original accounting routine checks the owner's ticket, including its
generation, before charging a task. The additional check verifies the source
CPU, slot, history address and worker address. It uses the sum of the two
service counters as a bounded index into the local log. A release requires
that the charged low-weight task advance from eleven to twelve while the
peer's count stays unchanged. The HIA routine stores the complete event
word at offset `0xd78` in the sender's worker by compare-and-exchange.
A second claim at the crossing fails. Later calls require that the receipt
still match the original earlier log entry. Each sender checks only its
own scheduling history.

The independent reference counts occurrences of each low-weight slot in
the weighted schedule. It requires the same complete worker receipt and
orders each observed AP3 interrupt after its source's triggering local
timer event. The previous checks for a halted AP3, notification mode,
worker context, saved registers, retirement and final pending state are
retained. A recorded dispatch on or before the service event is rejected.

## Checks and limits

The [host fixture](../tests/fixtures/x86_smp_idle_service.c) used 128
different CPU and phase combinations, exercising 20,480 service events
and 14,769 invalid or duplicate inputs. Each combination released one
worker. Six PC and Q35 cold boots captured 1,590 AP user interrupts and
twelve separate post-halt IPIs. AP3 resumed and retired twelve workers,
including 48 context switches through the complete worker lifecycle.
The campaign rejected 2,112 altered worker words and 68 altered log or
ordering inputs. Both raw and compressed replay passed.

| CPU | Peak bytes | Remaining bytes |
| --- | ---: | ---: |
| AP1 | 8,936 | 56,600 |
| AP2 | 8,936 | 56,600 |
| AP3 | 10,632 | 54,776 |

AP3 keeps the 128-byte lower reservation. Its peak includes both the
outer depth and the interrupt frame allowance.

Use the pinned inputs from the [dual-source test](x86-smp-idle-pair.md).
The host race fixture also requires a C compiler with pthreads.

```sh
export HIA_DISJOINT="$DISJOINT"
set -- python3 -IB tests/test_x86_smp_idle_service.py --compiler "$KERNEL_TLB" \
  --qemu "$QEMU" --switch-object "$SWITCH" --clock-gate "$CLOCK" \
  --gate "$IRQ_SWITCH" --entry "$USER_FRAME"
"$@" --output validation/x86-smp-idle-service-20261226 --replay
"$@" --output build/service
"$@" --output build/service --replay --pack build/service-pack
"$@" --output build/service-pack --replay
```

The starting barrier, one-shot per-source worker and post-user transfer
phase are unchanged. AP3 runs kernel workers. No user context migrates
to AP3 here. Concurrent scheduling can still coalesce notifications, but
these captures all contain independent deliveries. The default boot path
remains separate.
