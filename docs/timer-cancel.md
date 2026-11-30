# Exclusive-owner monotonic timer cancellation

This native HIA entry cancels the first exact (deadline, token) pair in the
same serialized timer queue as [arm](timer-arm.md) and [pop](timer-pop.md).
It does not read a clock. Requests cannot remove later equal records ahead
of earlier ones. Surviving rows keep their order, the vacated tail is cleared,
and generation advances exactly once on a successful cancellation.

Request: three little-endian u64 words (expected generation, deadline,
nonzero token). Reply: at least 32 bytes (status, next generation, token,
deadline). State: exact 2,064 bytes. The three buffers must be disjoint
and the caller must hold exclusive ownership. Check order is output
capacity, request/state shape and bounds, expected generation, empty
queue, all active records, exact match, and generation exhaustion. A
failure never changes state:

| Status | Meaning |
| --- | --- |
| 1 | Short output; no reply write |
| 2 | Invalid wire, count, requested deadline/token, or active record |
| 3 | Empty admitted queue |
| 4 | Nonempty validated queue without the requested pair |
| 5 | Stale generation |
| 6 | Matching record cannot be removed without overflowing generation |

Run `make -f tools/timer_cancel.mk test-timer-cancel HEPTA_COMPILER=/absolute/path/to/native-compiler`.
The Dot test checks 19,615 calls to actual HIA ELF entries against a
separate list model, including mixed arm/cancel/pop histories using the
same actual byte buffer, duplicate cancellation order, stale replay,
generation exhaustion and malformed terminal active records. The
separately compiled newest-match mutation is rejected. This is not IRQ
cancellation, concurrent synchronization, a Linux timer handle lookup,
or a live task-state transition.
