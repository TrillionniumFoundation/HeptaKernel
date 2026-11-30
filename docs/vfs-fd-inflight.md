# Serialized in-flight borrow witness (HOLD)

The native subject maintains one caller-seeded open file description in one
bounded ledger. Its local eligibility observation requires both zero aliases
in the admitted table and zero tracked in-flight borrows. Closing the last
descriptor therefore does not make the observation true while the lease is
outstanding. Release must present the current nonzero token. A second borrow
is refused while the single lease slot is occupied; token issuance never wraps.

The ledger takes four little-endian u64 words: object ID (nonzero, never
written), tracked aliases (0 to 64), active token (zero or equal to the
epoch), and issuance epoch. The 24-byte request is operation, object ID,
operand:

| Op | Operand | Transition |
| --- | --- | --- |
| 0 borrow | 0 | Requires a live alias, a vacant lease slot, and an epoch below u64 max; installs the incremented token. |
| 1 release | Current nonzero token | Clears only the active token; preserves epoch. |
| 2 observe close | New alias count | Requires a nonzero previous count and an exact decrease by one. |
| 3 query | 0 | Reads the local state without installing anything. |

The 40-byte reply is status, signed errno encoded as u64, remaining aliases,
newly issued token (zero outside successful borrow), and local eligibility
as 0 or 1. Short reply returns status 1 without any write. Malformed
input/state returns status 2. Refusals report EBADF for wrong object,
closed aliases or token mismatch, EBUSY for an occupied slot, and EOVERFLOW
for an exhausted issuance epoch; all leave state and reply tails intact.

The caller must supply disjoint valid spans and serialize all operations.
The close operand is a trusted caller observation, not an authenticated proof
of close: the composition test feeds the actual #356 object and surviving
alias count without changing #356. The caller owns continuity and must not
reset an epoch, reuse a live object ID, replay close receipts, or alter
descriptor or lease state outside the tracked sequence. A valid close and
its ledger update are not one atomic transaction. The slot models one
outstanding resource borrow and is not a general Linux reference count.

The Linux comparison uses real descriptor dup and close calls only for the
descriptor side. It does not simulate real in-kernel asynchronous Linux
I/O, reclaim any object, or establish cross-table ownership, locks, SMP,
crash recovery, guest integration, or full Linux qualification.
