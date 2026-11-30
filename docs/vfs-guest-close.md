# Bounded CPL3 descriptor close and deferred lease completion (HOLD)

The fixture starts with two aliases of one read-only RAM-file description
and no outstanding work. Actual x86-64 CPL3 SYSCALL/SYSRET executes:

1. Read through fd 0; returns `a`. After native routing, the supervisor fixture
   admits a deferred one-byte read by passing that live descriptor's table
   ID, row, generation and routed object to native descriptor-bound HIA.
   The supervisor saves the native-issued token and projects it into the
   close/release ledger. That deferred read has not yet executed.
2. Close fd 0; success. Native HIA retires the row, advances its cookie, and
   reports one surviving alias for the lease ledger. Before returning, the
   fixture attempts a second acquisition with the retired descriptor
   identity, current epoch and a vacant lease slot. The native operation
   must refuse without changing any of the 144 state bytes, even though
   fd 1 still holds the same description.
3. Read through fd 1; returns `b` from the shared cursor.
4. Close fd 1; success. Native HIA reports zero surviving aliases but does
   not mark the description eligible while the lease remains live.
5. Read through closed fd 1; native `EBADF`, and the user's buffer and
   adjacent canary remain unchanged.
6. Close fd 1 again; native `EBADF` with no second reconciliation.

After the user validates every result, its completion trap checks both
vacant rows, both advanced cookies, the exact backing bytes and cursor,
and the zero-alias ledger with the exact saved token still present. It then
completes the deferred read against the same preallocated description:
native HIA returns `c` and advances the cursor to 3. Releasing the exact
token clears the slot and returns native eligibility.

The independent Linux oracle uses actual read and close on aliases of
one open file description. A private duplicate is the ownership analogue
for the deferred read, not an assertion that Linux uses this lease ABI.

Run from the repository root with the locked compiler:

```sh
python3 -I -S -B tests/build_guest_close.py /absolute/path/to/native-compiler
python3 -I -S -B tests/test_guest_close.py qemu-system-x86_64
```

Three separately linked native controls omit the bound token store, ignore
the lease when deriving eligibility, or omit its clear on release. They must
fail after one, four and six admitted frames, respectively. Both PC and Q35
also verify that the refusal marker occurs between the second and third frame.
The native HIA sources used by the positive remain unchanged.

The small assembly fixture sequences fixed calls on one CPU and one
descriptor table. That single table is stored directly in the bounded
admission snapshot, while the other table is empty. Assembly projects the
existing release/reconciliation ledger under exclusive fixture ownership;
there is no atomic multiword or SMP protocol. It is not a general syscall
dispatcher or user-copy API,
not a real asynchronous scheduler, and does not free or reuse backing
storage. It validates no cross-table or SMP ownership and promotes no
Linux compatibility obligation.
