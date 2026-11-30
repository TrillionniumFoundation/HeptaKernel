# Host-owned two-table native FD serialization (HOLD)

The native HIA reissue, two-borrow, final-close and hold subjects require
exclusive buffers. This host validation adapter keeps a private copy of
one object ledger and two declared one-row tables. Every operation holds
one POSIX mutex from the state snapshot through native evaluation,
cross-table validation, commit and receipt capture. A response contains
the native result, a monotone commit/observation ordinal, and the exact
post-operation snapshot. The lock protects both rows, the entire ledger
and the ordinal. Caller buffers are disjoint; destruction requires
joined callers.

Closing a row and adjusting the ledger is one transaction. An observer
cannot see a closed row with its old alias count. The implementation
runs native validation on the candidate copy before publication; a
validation failure returns an error without altering either state or
caller receipt. Reissue also remains atomic with respect to both
lease releases: a competing call can succeed only after the last lease
is gone. The adapter performs no independent allocation or data free.

The Linux host test submits 96 histories in barrier-synchronized batches
to application threads and replays 1,056–1,152 calls by captured
ordinals against the separate Python subject models. It checks response
words, complete snapshots, uniqueness of the ordinal, and observed
nonoverlapping call order within each group. History boundaries are
joined. Tests cover competing reissues, duplicate closes, both table
aliases closing in the same round, two borrow slots, observations, and
a release/reissue race. A separate comparator uses actual Linux
open/dup/read/close to verify 128 concurrent reads on a shared file
description with a common cursor. Linux is not asserted to expose the
host HIA lease or generation ABI.

Two compiled controls are checked. One serializes individual C copies
but splits the operation lifetime so competing calls evaluate the same
snapshot, producing two successes which the serial oracle rejects.
The other intentionally omits close/ledger reconciliation; native
validation fails and the complete transaction remains uncommitted.

This adapter is a bounded Linux-host fixture: it is not shipped in the
guest, does not implement SMP-safe native ownership or arbitrary-length
tables, and says nothing about other owners, global lookup, reclamation,
interrupt masking, process fork or DMA. No acceptance gate is raised.
