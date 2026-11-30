# Host Linux clockevent handoff through timerfd

This qualification calls the actual native HIA arm, cancel, pop and
[IRQ action planner](timer-irq-plan.md) on one private state allocation.
The thin host test adapter forwards admitted PROGRAM and DISARM receipts
to real Linux `timerfd_settime` using CLOCK_MONOTONIC and absolute time.
It refuses stale receipts before invoking the host API, leaves DRAIN_DUE
with the native queue owner, and compares an actual descriptor readiness
event, one-shot expiration count, and observed clock with the programmed
deadline. The empty-queue disarm is checked with `timerfd_gettime`, not
just absence of a readable event. Linux x86-64 LP64 is required.

```sh
make -f tools/timerfd_bridge.mk test-timerfd-bridge HEPTA_COMPILER=/absolute/path/to/native-compiler
```

This exercises a real host timer delivery and an owner transition after
that delivery. It does not program the guest APIC, install an IRQ vector,
or perform task run-queue wakeup. It does not qualify any Linux kernel
acceptance gate or establish a wake latency bound.
