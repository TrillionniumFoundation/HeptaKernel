# Coalescing two asynchronous wakes on AP3

The [four-CPU test](../tests/test_x86_smp_idle_drain.py) keeps the independent
AP1 and AP2 CPL3 timers and the two private worker contexts from the
[dual-source run](x86-smp-idle-pair.md). AP3 may now complete both jobs after
one halt and one hardware notification. An arriving request after release
still causes its own wake. No new timer-count rendezvous is required.

## Publication and retirement

The [pending word](../src/x86_smp_idle_pending_v1.inc.hepta) at
`0x5a0d70` starts at zero. Each producer first makes its own task runnable
and writes the existing generation receipt. The first publisher installs
its aligned queue address in the pending word and sends its assigned IPI.
The second publisher can set bit zero of that address. In this case it
leaves its own worker ready for the receiver and omits a redundant IPI.

The only other legal case during that compare-and-exchange is a transition
to empty. AP3 has completed the first job, so the second sender claims the
empty slot and issues a fresh notification. This bounded retry depends on
the two single-use producer slots and the absence of reuse during the boot.

| Sender result at worker offset 0xd60 | Effect |
| --- | --- |
| 1 | Acquired an empty slot and issued an IPI |
| 2 | Joined the other worker's pending notification |
| 3 | Claimed a slot released between observation and publication, then issued an IPI |

The receiver checks the active interrupt against the pending owner.
It retires the dispatched worker off its stack before trying to clear the
pending word. A marked word instead transfers ownership to the second
worker. [HIA code](../src/x86_smp_idle_drain_v1.inc.hepta) checks AP3,
its GS base, an empty ISR bank, the priority state, the ready ticket
and suspended stack. It records the preceding worker at offset 0xd68,
claims the next generation and selects the saved stack. The fixture's
additional comparison and branch re-enter the existing switch site with
interrupts disabled. This path skips a second HLT and records no second
IRQ frame. The earlier TPR check remains active for both retirements.

A fresh boot must reconstruct the earlier two-vector image before linking
the three new controllers. The checker validates each actual IPI against
the global QEMU sequence and its sender's seventh timer event. For a direct
drain it requires a matching second publisher, predecessor receipt, empty
IRQ frame and completed stack and generation records. It checks both
workers' complete workspaces, including the inactive frames, sentinels,
watermarks, canaries and final empty pending word.

## Checks and limits

The host fixture invokes the three HIA pending-word functions on local
memory. It covers both publication orders and a controlled release between
observation and publication. Two host threads also compete in 64 simultaneous
send rounds and 64 release races. These trials exercise the atomic state
transitions independently of the hardware.

Six cold boots on PC and Q35 observed 1,590 AP user interrupts. All six
boots in the archive coalesced the two notifications. Six post-HLT IPIs
led to twelve resumed and retired workers and 48 real worker switches.
AP1 went first twice, AP2 four times. The first run on each board rejected
2,112 alterations to the worker records in total. Both raw and packed replay
passed. The archive does not demonstrate a retry after release. Separate
exploratory launches also observed two independent deliveries, and the host
probe checks the retry state explicitly.

| CPU | Maximum stack depth in this phase | Remaining |
| --- | ---: | ---: |
| AP1 | 10,216 | 55,320 |
| AP2 | 10,232 | 55,304 |
| AP3 | 10,632 | 54,776 |

AP3 reserves 128 bytes at the lower end of the 64 KiB stack. The bound
includes the original 16-byte depth and the larger of the direct call
chain and the interrupt callback with its 160-byte frame.

Use the pinned inputs from the [dual-source test](x86-smp-idle-pair.md).
The host race fixture also requires a C compiler with pthreads.

```sh
export HIA_DISJOINT="$DISJOINT"
set -- python3 -IB tests/test_x86_smp_idle_drain.py --compiler "$KERNEL_TLB" \
  --qemu "$QEMU" --switch-object "$SWITCH" --clock-gate "$CLOCK" \
  --gate "$IRQ_SWITCH" --entry "$USER_FRAME"
"$@" --output validation/x86-smp-idle-drain-20261226 --replay
"$@" --output build/drain
"$@" --output build/drain --replay --pack build/drain-pack
"$@" --output build/drain-pack --replay
```

The number of direct drains may differ across fresh launches. The protocol
accepts one job per source, one receiver and two distinct queue addresses.
It does not implement general same-slot reuse, AP3 migration of a CPL3
context or default boot selection. The startup barriers and subsequent
kernel transfer phase remain unchanged.
