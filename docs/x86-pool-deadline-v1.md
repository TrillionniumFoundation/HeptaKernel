# HIA deadlines on suspended pool tasks

The [deadline fragment](../src/x86_pool_deadline_v1.inc.hepta)
uses the existing HIA pool wait, stack update and peer wake code.
The [composer](../tools/compose_x86_pool_deadline.py) binds the same
PIT channel 2 polling function used in the native timeout test.

One CPU advances a shared 64-bit clock in pool header word 2. Each
slot reserves words 2 and 3 for an exact armed ticket and absolute
deadline. Initially both slot words must be zero. A zero deadline is
valid at clock wrap. The ticket independently identifies a live timer.

## ABI

Each export starts with pool address, pool byte length and CPU ID.
All arguments and results are unsigned 64-bit words.

| Export | Remaining arguments | Result |
| --- | --- | --- |
| f0 | Lease, held ticket, controller record | Next expected ticket after parking |
| f1 | Lease, held ticket, peer witness | Next expected ticket if due |
| f2 | Clock controller witness | Number of observed low PIT samples preceding the rising edge |
| f3 | Lease, held ticket, peer witness | Bounded wait followed by f1 |

The owner calls f0 after returning from the task. Supply four
controller-local words containing the previous SP, actual suspended
SP, wait class 1 and a relative delay from 1 to 65,535 ticks.
The HIA saves the frame, commits the wait and publishes the deadline
followed by the original ticket. No other wake path may service that
slot while armed. The caller publishes work to its peer only after
successful arming.

Only CPU 1 may use f2. It must exclusively control PIT channel 2.
The existing HIA observer programs a mode 0 count of 1,193 with the
speaker disabled. It polls port 0x61 for at most 262,144 samples and
restores the prior gate. The HIA advances the logical clock by one
only after observing both a low sample and expiration. The number
of logical ticks measures successful one-shots. It is not a wall
clock measurement.

The paired CPU can call f1 once or f3 for up to ten million clock
reads. The signed modular comparison requires servicing deadlines
within half the 64-bit clock range. Firing checks the original lease,
ticket and parked class, claims the timer, clears its metadata and
signals exactly that generation through the HIA peer wake. Duplicate
or premature fire returns zero. Zero also reports refusal or exhausted
polling. An all-ones conflict requires quarantine.

## Host validation

~~~sh
python3 -IB tools/compose_x86_pool_deadline.py > build/pool-deadline.hepta
"$K" < build/pool-deadline.hepta > build/pool-deadline.o
python3 -IB tests/test_x86_pool_deadline.py --compiler "$K"
~~~

The [host suite](../tests/test_x86_pool_deadline.py) uses injected
clock values and synthetic SPs. All 80 expirations resumed and
retired, including 28 wrapping deadlines and 40 late deliveries.
It checked 1,681 unchanged refusals, including stale generations,
partial records, one tick short, wrong wait class, incorrect clock
CPU and duplicate fire. The host never executes the valid port I/O
path. Actual channel 2 polling requires a freestanding guest.
