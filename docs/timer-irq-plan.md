# Exclusive-owner timer backend action plan

Given a monotonic clock sample, choose one backend action against the exact
owner generation and serialized queue shared by the bundled native
[arm](timer-arm.md), [cancel](timer-cancel.md), and [pop](timer-pop.md).
First validate all active rows. Empty queues return DISARM; the earliest
due row, including equality, returns DRAIN_DUE; a future earliest row
returns PROGRAM with absolute deadline and positive delay. Stable insertion
order resolves ties. The plan never mutates the queue. Applying the plan
must be serialized against owner writes and include the stamped generation.

All words are little-endian unsigned 64-bit encodings. Request is exactly
16 bytes (expected generation, monotonic sample); reply has at least 48
bytes (status, generation, action, token, absolute deadline, delay); state
is exactly 2,064 bytes. The fixed native ABI uses a mutable-buffer slot for
state, but the entry never writes that slot. Buffers must be disjoint,
held under the same exclusive owner. Generation and shape are checked
before interpreting active rows. Time and deadlines must fit the same
nonnegative signed-63-bit time domain.

Status 0 means an admitted plan. Actions 0, 1, and 2 mean DISARM, PROGRAM,
and DRAIN_DUE respectively; action 0 zeros token, deadline and delay, and
action 2 zeros delay. Status 1 means short output with no write; status 2
invalid request, state shape, count, time or active row; status 5 stale
generation. A written refusal zeros all reply words after status.

```sh
make -f tools/timer_irq_plan.mk test-timer-irq-plan HEPTA_COMPILER=/absolute/path/to/native-compiler
```

Two Dot runs checked 23,897 direct native calls each in static edge cases
and persistent shared-buffer traces. A due plan agrees with the actual
native pop decision under the same generation, and successful queue
mutations invalidate any prior same-generation plan. A separately compiled
strict-before mutant was rejected on exact expiry. This is the numeric
handoff protocol, not an IRQ handler, interrupt-controller programming,
clock driver, or a runnable-task transition.
