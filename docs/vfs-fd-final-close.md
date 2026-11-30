# Serialized final descriptor close and alias enumeration (HOLD)

A separate native HIA subject extends the bounded FD table experiment on the
exact combined guest IRQ/FD tree bd5d1ab88f37254981ae4b7c8b9cf345c4da572b.
It does not change existing subjects, guest images, production compiler or
Linux acceptance ledger.

The request is two little-endian u64 words: descriptor index and expected
generation. The 40-byte reply is status, signed errno, closed object identity,
advanced descriptor generation, and number of remaining aliases in this
table. A short reply writes nothing; invalid request/table extent gives
status 2. An out-of-range, closed or stale handle yields EBADF; generation
exhaustion yields EOVERFLOW. After these initial admission checks the native
code scans all 0..64 slots, rejecting malformed rows or inconsistent access
modes for the same object identity before mutating any slot. It excludes the
closing slot from its count, then clears object and mode and advances the
generation once. All other bytes are unchanged. A zero remaining count
means only that no matching object ID survives in the supplied table.

Caller obligations: exclusive serialized access, disjoint valid buffers,
complete supplied table for the claimed local count, trusted stable
open-description identity. No atomic transaction, global reference count,
mapping or in-flight reference tracking, object reclamation, concurrent
authority, or guest close syscall is claimed. In particular, zero aliases
does not authorize freeing backing storage.

The separate native differential covers all 0..63 surviving alias counts,
both endpoint slots, malformed unrelated/alias rows, wrong generation,
overflow, request/response/table extents, seeded cases, and actual Linux
dup/close cycles including a separate open of the same inode. The
independent oracle checks the entire request, reply, table and all guards.
Six separately compiled negative controls distinguish the alias count,
self exclusion, stale generation, unrelated malformed slot, inconsistent
alias mode and generation update. Both native builds must agree exactly.
The hosted workflow is separate. All 17 gates and 422 syscall obligations
remain HOLD.
