# Exclusive-owner monotonic timer enrollment

The native HIA entry appends a timer to the same serialized queue consumed by
[timer pop](timer-pop.md). Existing rows stay in insertion order, including
equal-deadline rows. All active rows are validated before any mutation.

All numeric words are little endian and 64 bits. The three disjoint buffers
are a 24-byte request (expected generation, absolute deadline, opaque token),
a reply of at least 32 bytes (status, next generation, token, deadline), and
exactly 2,064 bytes of private state (generation, count, 128 deadline/token
pairs). The caller supplies deadlines in one monotonic clock domain, within
signed nonnegative nanoseconds. Tokens are nonzero, but their uniqueness and
meaning belong to the caller. Inactive rows are not interpreted.

| Status | Meaning |
| --- | --- |
| 0 | Appended one row and advanced generation |
| 1 | Short output; no state or reply write |
| 2 | Invalid wire, count, deadline, token, or enrolled row |
| 5 | Stale generation |
| 6 | Generation exhausted |
| 7 | Valid queue has no room |

Check order is reply capacity, request and state shape, new row and count,
generation match, active rows, capacity, then generation exhaustion. Refusal
does not alter state and writes only a nonzero status in the reply prefix.
On success the next free row, count and generation are published, and all
other state bytes are preserved. Caller-held exclusivity is a precondition;
the ABI does not program a timer, deliver an interrupt, or wake a task.

```sh
make -f tools/timer_arm.mk test-timer-arm HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The Dot run executes 16,020 calls through actual x86-64 HIA symbols, including
24 mixed arm/pop traces in persistent shared state, a full 128-entry tie trace,
capacity and stale controls, malformed terminal active rows and short buffer
boundaries. The runner compares independent Python results, complete state,
unchanged request, and reply red zones. Each linked shared object's .text
matches the pinned compiler object's .text and carries no undefined symbols.
A separately compiled no-generation-advance mutation is rejected.
