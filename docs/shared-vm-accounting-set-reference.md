# Independent mapping-set reference for the fixed VM accounting extension

## Status

This package contains source and manually specified finite expectations. Neither
the reference program nor any target, original Machine, compiler, native object,
or CI workflow was executed while authoring it. Both executable entry gates are
None. The current target candidates are the exact adapter 37716969b18a58e700b2010f4892d743160d0707,
coordinator 7a955191a37b3e6bcc47820f89745af5b115ba73, and transaction
contract d64102474869a43db3acd9860c60bc5716ea2026. Their existence does not
qualify an object, a caller, or a live MM.

The independent model source is tools/check_shared_vm_accounting_set_reference.py.in.
The finite input is transaction-cases.json under this package's validation
directory. The catalog identifies every complete original input.

## Independent mathematical object

A state is a dictionary of virtual page addresses and their declared mapping
roles/permissions. The model rebuilds sets of all members for every projection;
it does not add a target delta to a previous counter. A nonzero anonymous owner
slot remains a mapping when its permitted protection is NONE. The PTE write bit
distinguishes writable permissions only after membership is established.

The original Linux predicates are retained in the complete pinned mm/vma.h
(36973abaa015a8747001e7b55930f444019c4d3b). The priority comes from the pinned
mm/mmap.c vm_stat_account (4bf26b0f1e6e36dc089cfa8abd90b015a943fd77):
executable without WRITE or STACK; otherwise stack; otherwise private writable
without STACK; otherwise uncategorized. Total includes every member. READ is not
a prerequisite for the data predicate. Shared executable mappings are classifier
controls, not newly accepted anonymous runtime mappings.

The explicit disabled-shadow-stack profile gives masks READ1, WRITE2, EXEC4,
SHARED8 and STACK256. The four count sets are computed without importing or
calling the existing HIA account function.

The eight fixed members are code0x40000000, stack0x40002000, four data pages
0x40004000..0x40007000, and two copy pages0x600000/0x601000. Their independent
projection is total8/exec1/stack1/data6. The two copy pages cannot be reached by
the supported anonymous or heap mutation windows. Heap pages are private RW;
anonymous pages are private nonexecuting and admit prot0/1/2/3 only. Prot2/3
normalize to the same x86 PRESENT|WRITE bits; the reference preserves their
equivalent accounting classification.

## Transactions and the corrected public commit guard

The original outer HKVMC002/HKVMR002/version2 header is unchanged. Only the
accounting extension is HKMMAC03/version3, with profile0. Official64 occupies
[1280,1344), of which the first32 bytes are counts. Staged words occupy
[1344,1408); original account input/output and two projections extend through1552.
The coordinator's new private handoff[1552,1576) is outside the adapter stage
write allowance.

The model separately records old official bytes, candidate mapping sets, stage,
publisher outcome, global epoch advancement, and account commit. Stage never
publishes official counters. A publisher refusal keeps official64 unchanged.
A subsequent stage clears ready and recomputes its proposal from current members.

The earlier author proposal permitted repeating an unchanged copy. That proposal
is historical and is not implemented by this final model. Revision377169
requires ready1, a nonwrapping source+1 target, matching advanced global epoch,
valid kind, matching initial/live official state, old projection agreement, and
new projection agreement. A repeated ready0 commit, a commit before staging, and
a commit after failed publication return status2 without writes.

A successful commit copies staged counts and target epoch and consumes ready.
It does not compute or add another delta. The model compares the complete64-byte
official record, including its magic/profile/version/epoch. Standalone refusal
controls compare the complete context, not only the four counters.

The guard is stored correspondence under the exclusive-caller contract. It
does not independently authenticate a real hardware publication. The ordinary
native fixture to follow may model publisher success by changing global360;
that will not be called physical mapping or TLB qualification.

## Failure and syscall distinctions

The history recipe separates syscall outcome from commit outcome. In particular,
an admitted positive mprotect prefix followed by a hole can publish and commit
while returning -ENOMEM. A zero prefix does not commit. A publisher refusal after
preparing that prefix returns the original failure path and preserves official64.

Queries, policy refusals, empty accepted requests and byte-only brk changes skip
account stage/commit. A byte-only brk change can modify its original byte state
without changing the mapping epoch or the accounting record. A nonempty
same-permission mprotect still advances the original mapping epoch even if all
four count values are unchanged.

Failure schedule entries explicitly describe hypothetical outcomes of existing
allocation/zero/ownership/shadow providers. They are reference event cases; they
do not claim that an unchanged healthy provider spontaneously failed, or authorize
a new stub in a future qualified execution. Concrete captured traces must bind
their actual caller/fixture mechanism separately.

Malformed official state is subject to the new coordinator ac_state early gate.
The standalone account admission controls are separate from normal coordinator
histories. They must not be interpreted as proof that a malformed full runtime
request reaches the standalone stage.

## Exact finite source recipe

There are15 history recipes containing93 explicitly listed steps; these numbers
were counted from authored JSON records, not from a model execution. The histories
cover first seed and failed seed, direct/duplicate commit refusals, brk query,
byte growth/shrink/regrowth, the64-page ceiling, anonymous first-fit with holes,
NONE/RO/WRITE/RW conversion, same-permission publication, positive-prefix ENOMEM,
rollback and retry, interrupted stage, maximum epoch, immutable fixed copy pages,
and full-window NONE occupancy.

There are20 independent Linux predicate controls,21 complete commit-admission
controls,5 isolated projection controls, and6 wrong-shape controls. The
projection controls deliberately distinguish active/inactive permission tables
and current/staged anonymous books. Kind2 must use current anon8192 and the active
table with staged heap16928. Poisoned scratch is an ordinary standalone helper
test; it is not asserted to satisfy the full coordinator ownership admission.

The reference reader can compare future complete captured40960-byte contexts.
Its whole-history compare_step checks all original mapping members and official64
before/after each step, successful stage words and projections, public commit
guards, and whole-context preservation on refused commit. The separate projection
and shape controls check their component write extents. The forthcoming finite C
harness and saved-data reader must additionally enforce the exact successful-stage
and successful-commit write extents for every history call. Controller Linux
results and publisher success/failure events are simulated logical inputs; only
the ordinary stage/commit adapter entries and their original account provider are
planned native observations. No privileged VM source is loaded or executed.

## Next finite native component test

Only the ordinary adapter and the existing original disabled account object may
be linked into the forthcoming native harness. The privileged coordinator object
is excluded. The source ABI requires stage(pointer,length,kind)->u32 and
commit(pointer,length)->u32. Actual emitted wrapper/object bytes and their fixed
qualification still have to be checked before execution.

The planned context is40960 bytes in guarded allocation. The successful stage
write allowance is[1344,1552); successful commit may change[1280,1344) and
[1392,1400). Refused commit and wrong shape must preserve every context byte.
The model's histories remain ordinary test data and do not prove scheduler,
SMP, lock, CPU ownership, atomicity, or Linux runtime acceptance.

No candidate execution, AST parsing, compiler call, native call, or ref update is
part of this source package.
