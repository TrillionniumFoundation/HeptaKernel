# Exclusive-owner due timer removal in native HIA

This component mutates an ordinary bounded timer array under caller-held
exclusive ownership. It finds the earliest live deadline and its opaque
token; ties keep the first row in the submitted order. An already-expired or
exactly-due timer can be removed only when the expected generation matches.
On success the remaining active rows are compacted stably, the vacated row
is cleared, count is decremented, and the generation advances once.

All numeric fields are little-endian 64-bit words. The `f0` entry takes three
disjoint buffers: exact 16-byte (expected generation, sampled time) request,
at least 32 bytes of reply, and a private exact 2,064-byte state. State begins
with (generation, count) and reserves 128 (absolute deadline, nonzero token)
rows. Only the active prefix is interpreted. Clock and deadlines use
nonnegative signed nanoseconds in the same caller-supplied clock domain.
The reply fields are (status, next generation, token, absolute deadline).

| Status | Meaning |
| --- | --- |
| 0 | One due record removed |
| 1 | Short reply; nothing accessed beyond querying lengths |
| 2 | Malformed wire or time, count or active row |
| 3 | Empty after generation validation |
| 4 | No deadline due |
| 5 | Expected generation stale |
| 6 | A removal would overflow generation |

Every refusal leaves the state byte-identical. Only the status word is
nonzero in a written refusal reply. A short reply is not written at all.
All available active records are checked before mutation. No synchronization,
atomic visibility, cancellation race handling, actual task wake, or Linux
hrtimer tree integration is claimed. The owner must serialize readers and
writers, provide writable memory for valid extents, and select the proper
time domain. The generation catches stale sequential requests; it is not a
concurrency or authority mechanism.

Run the exact pinned HIA compiler:
```sh
make -f tools/timer_pop.mk test-timer-pop HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The Dot host compared 9,313 native calls with independent list semantics,
including 70 draining traces with stale replay after every successful pop,
exact before/after bytes, and protected page edges. The emitted object had no
undefined symbols and linked .text was byte-identical. A genuinely compiled
control which removed the generation advance was detected.
