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

A separately linked variant leaves the original four synchronous images
byte-identical and turns completion into a bounded hardware event. Once the
six user comparisons finish, the CPL0 observer checks both closed rows and
the live token, programs a one-shot PIT and parks with `STI; HLT`. The
native-built IDT routes the hardware IRQ0 to the deferred read and release.
The handler checks the captured supervisor wait frame and PIC ISR0, completes
the read and release using the original native HIA routines, issues EOI and
returns with IRETQ. The resumed observer requires one completed operation,
cursor 3, a released token and cleared ISR0 before reporting success.

Both PC and Q35 capture QEMU interrupt traces. The gate requires a CPL3
observer trap followed by exactly one hardware IRQ0 at the linked CPL0
resume RIP; the serial order is waiting, entered, released, resumed, pass.
A handler that acknowledges without doing the work must return to the
observer and fail explicitly. A native release that omits the token clear
fails inside the handler. Neither control may report release or success.

A further separately linked fixture reissues the same preallocated
32-byte backing slot. Before the PIT is armed, the new compiled HIA
subject refuses a reissue while the retired object's lease remains live.
The supervisor compares all 176 bytes of descriptor and backing state
against the immediate snapshot. Only after the old held read returns
`c` and IRQ0 releases token 41 does the subject accept the exact vacant
shape, clear all eight payload bytes, install new byte `x`, and issue
object 202 into the same descriptor row with generation 12. The observer
compares the entire resulting 176-byte state, verifies that the old
generation 10 cannot route, then uses the fresh generation and native
RAM read to retrieve `x` at the new cursor. The old release ledger
remains retired and the fixture ends without borrowing from the new object.

Both PC and Q35 require refusal before IRQ entry and successful reissue
after IRETQ. A separate control that leaves residual payload bytes fails
after IRETQ and before any replacement read. All seven previous images
remain byte-identical. This is one static-slot reuse transition; there is
no general allocation, physical page free, or user ABI for reissue.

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
not a general asynchronous scheduler or driver, and does not free physical pages or provide a general allocator. It validates no cross-table or SMP ownership and promotes no
Linux compatibility obligation.
