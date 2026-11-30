# Serialized two-table descriptor generation reissue (HOLD)

The native HIA subject takes the exact two-table layout from the cross-table
hold qualification, as a mutable state buffer: two distinct declared table
identities, two bounded row counts, current mode and a five-word lease ledger,
followed by both complete supplied row arrays. Request words are expected
old object ID, new object ID, expected lease epoch, destination table ID,
destination slot index, expected slot generation, and new mode. The response
is five words: status, object ID, incremented epoch, incremented descriptor
generation, destination table ID. Status 1 means short response, 2 means
rejection without state mutation; status 0 commits the bounded transition.

Reissue requires zero declared aliases, both leases empty, a complete scan
of both row arrays rejecting references to either old or proposed new ID,
valid row shapes, exact expected epoch and destination generation, a vacant
destination and nonwrapping increments. The vacant generation must be at
most UINT64_MAX−2: installation uses one increment and the inherited close
uses a second. At the boundary the row installs at UINT64_MAX−1, then closes
to a terminal vacant row at UINT64_MAX. The reissue rejects already exhausted
destinations without changing the state. The new ID must be strictly greater
than the old ID; the epoch is preserved monotonically across reissue and
advanced once. Only after these checks does the native code install the
new slot, update mode/object/alias count/epoch in the supplied state.
Old object release and stale token and descriptor-generation close are
rejected by the inherited independent native subjects.

Qualification: two runs of the locked production HIA compiler, identical
reports, 5,888 guarded randomized calls (256 primary successful reissues),
120 composed reissue attempts with actual native close/lease/hold subjects,
72 successful native close receipts, 24 stale close refusals, 48 actual
Linux alias closes and 24 numerical Linux descriptor reuses opening a
different file and reading the new bytes. Linux comparator uses actual
dup/close/open in one process; the inherited cross-table comparator
separately exercises forked tables. Eight independently compiled mutants
test old reference, new collision, second lease, expected epoch, expected
slot generation, epoch overflow, insufficient close generation headroom,
and incorrect epoch advance. Six boundary cases cover both table choices,
including successful native close and ledger drain of the last issuable row.

Eight 32-generation chains feed the complete returned snapshot into the
next reissue, alternating between the two tables without resetting rows,
object IDs or epochs within a chain. Across 1,272 guarded reissue attempts,
they check 256 successful transitions and refusals for replayed epochs,
previous slot generations and previous lease tokens. The paired sequential
Linux open/read/close check obtains 248 same-number descriptor reuses
while alternating payloads. It does not claim a kernel lease ABI or test
concurrent reclamation.

This is a serialized exclusive-caller, disjoint-buffer, bounded two-table
transition, not a global object allocator, concurrent transaction, crash
recovery, data-page reclamation or a complete Linux open/close path. The
new ID is only locally checked and requires external global identity
authority. The complete supplied rows and ledger are caller-owned; no
claim is made for omitted tables, other observers or DMA. No coverage row,
production toolchain lock, main, or full-acceptance gate is changed.
