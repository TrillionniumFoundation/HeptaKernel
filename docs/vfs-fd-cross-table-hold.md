# Two-table descriptor lifetime hold (HOLD)

`vfs_fd_cross_table_hold.hepta` takes an immutable, fixed-cohort snapshot
of exactly two independently named descriptor tables and one #359
two-borrow ledger. It reports eligibility only within those declared
domains. Both domains must be observed under the same external
serialization, with complete tables and stable object and domain identity.

The little-endian request begins with ten u64 words: two distinct nonzero
table IDs, the two row counts (0 to 64 each), the target object's access mode,
and the five #359 ledger words (object ID, tracked alias count, two active
tokens, epoch). Both complete table row sequences follow, in order, each in
the #356 layout (generation, object ID, mode, reserved). The third native
ABI argument must be an empty extent. The reply is five u64 words: status,
first-table target count, second-table target count, live borrow count, and
bounded eligibility. A reply shorter than 40 bytes is unchanged (status 1);
malformed or inconsistent snapshots yield status 2 and no eligibility.
Requests and guard tails are unchanged.

The native code scans both tables, requiring valid row shape and consistent
access mode for aliases of the target. It reconciles the two counts with the
ledger and checks both live tokens against the admitted epoch. A local zero
does not imply an all-table zero. Once both tables are empty, either
outstanding token still prevents eligibility. An eligible report is only a
predicate over the caller's fixed two-table cohort and two lease slots, not
a reclamation action or proof that other owners do not exist. The validator
does not establish table authority, snapshot authenticity, atomicity, true
in-kernel asynchronous borrows, reference counting, SMP, or Linux coverage.

The independent Python oracle and guard checks exercise actual compiled HIA.
For the composed witness, parent and forked child have distinct actual Linux
descriptor tables referencing the same open file description. Each process
closes it in both orderings; the survivor reads the next byte of the shared
file cursor. Each corresponding HIA table is independently mutated by
native #356 close, its genuine local receipt is combined with the surviving
table count, and the native #359 ledger carries both tokens through close.
Five separately compiled controls falsify omission of the second table,
omission of live leases, ledger mismatch, duplicate domain IDs, and access
mode mismatch.

```sh
python3 -I -S -B tests/test_vfs_fd_cross_table_hold.py /path/to/native-compiler build/fd-cross-a
python3 -I -S -B tests/test_vfs_fd_cross_table_hold.py /path/to/native-compiler build/fd-cross-b
cmp build/fd-cross-a/report.json build/fd-cross-b/report.json
```
