# Generation-tagged x86 stack pool

The [HIA module](../src/x86_stack_pool_v1.hepta) supports 1 through
64 guarded stack slots and an even number of fixed CPUs from 2 through
64. Every slot has its own ready set and stack table. Simultaneous
owners operate on disjoint tables. Slots can pass to different CPUs
across successive lifetimes.

## Memory contract

Provide a zero-initialized pool with one 4 KiB header and 32 KiB per
slot. Set header word 0 to the page-aligned origin of contiguous 64 KiB
controller stacks and word 1 to the CPU count. Both regions stay mapped,
disjoint and page-aligned, with immutable geometry. The CPU witness is
an eight-byte-aligned address of a live controller-local word above the
low 128 bytes. The checks assume trusted CPU identity and a genuine
witness. No asynchronous reader or stack pin may survive acknowledgement.

| Slot byte offset | Extent | Purpose |
| ---: | ---: | --- |
| 0 | 8 | Generation-tagged atomic state |
| 8 | 8 | Exact final ticket acknowledged by the owner |
| 64 | 512 | Ready set using the physical slot's one-based ID |
| 576 | 2,560 | Stack table, including per-CPU peaks |
| 4,096 | 4,096 | Lower guard |
| 8,192 | 16,384 | Task stack |
| 24,576 | 4,096 | Upper guard |
| 28,672 | 4,096 | Reserved |

Guards may contain caller-provided canary patterns. They are separate
from stack storage and stay untouched. A physical slot number identifies
a reusable resource. Its full ticket includes a generation and CPU.
Process ID allocation is outside this module.

## Operations

Every argument and result is an unsigned 64-bit value. The first three
arguments are pool address, byte length and CPU. The last is the witness.
A zero result means refusal. All-ones means an unexpected conflicting
write during commit and requires quarantining the affected slot.

| Export | Arguments between CPU and witness | Successful result |
| --- | --- | --- |
| f0 | One-based starting slot | Reservation ticket |
| f1 | Reservation ticket | Pristine SP for the first claim |
| f2 | Reservation ticket, final ready ticket | Owner acknowledgement of the final ticket |
| f3 | Reservation ticket, final ready ticket | Peer acknowledgement of the final ticket |
| f4 | Reservation ticket, final ready ticket | Cleared stack base |
| f5 | Reservation ticket | Cancelled and cleared stack base |

The allocator scans at most the configured capacity and wraps at its
end. A free state is zero on first use, then the last retired ready word.
A locked compare and exchange replaces that exact state with a tagged
reservation. The lease includes the slot ID, owner and first generation.
The first claim starts at generation 2. Later claims start one beyond
the previous retirement. Admission requires room for two claims, even
when the workload only needs one. Generation exhaustion is permanent.

The reserving controller supplies the pristine frame at top minus 64.
The HIA checks six zero callee-save words, one nonzero entry word and
a zero spare word. The caller must supply a valid entry address. The
activation writes the slot-specific table row and idle ready word.
Use the existing ready set and selector on this slot's page. The first
ready claim must equal the reservation ticket. A resumption requires
recording the new suspended SP before releasing its current ticket.
The owner retains exclusive use across these yields.

After a terminal yield back to the controller, retire the ready word.
The owner acknowledges the actual final ticket using f2. Its peer,
identified by XOR of the CPU ID with one, confirms it with f3 and may
then reclaim with f4. These operations verify the original reservation,
exact final generation, retired ready word with no owner, stack geometry
and absence of unrelated ready entries and table rows. Only after both
acknowledgements may the reclaimer clear the 16 KiB body, four metadata
words and owner receipt. It retains CPU peaks and publishes the final
retired generation as the last write.

An unactivated reservation may be cancelled by its owner using f5.
Cancellation scrubs the stack, consumes that generation and records its
retired word. A cancelled ticket cannot activate a later lifetime.

## Host validation

~~~sh
python3 -IB tests/test_x86_stack_pool.py --compiler "$K"
~~~

The [host runner](../tests/test_x86_stack_pool.py) uses immutable source
snapshots and verifies two native compilations of each HIA object. Eight
threads compete for three slots over 64 rounds. Each round has exactly
three distinct winners and five denials. The guest-independent tests
also traverse all 64 slots from a wrapping cursor, exercise both CPU
extremes and seed a free generation two below the maximum to check
exhaustion. Additional sequential lifetimes include cancellation and
one through five claims.

The suite recorded 597 ready claims, 285 releases, four cancellations
and 320 denials under contention. Another 6,512 refusals were checked
against the whole allocation. These include malformed geometry, stale
tickets, old leases presented after new reservations, altered metadata,
missing acknowledgements and duplicate release. The host tests exercise
real native operations on private memory with numeric stack metadata.
They do not switch the host execution stack.
