# Native HIA queues — 2026-12-27

Four HIA components with 13 exported operations passed ordinary native execution.
The selected primary and independent campaigns made **49,331 ordinary subject
calls** with complete allocation comparisons. Whole-Linux acceptance remains
**HOLD**.

## Delivered implementation

| Component | Operations | Primary calls | Protected calls | Compiled incorrect implementations detected |
| --- | --- | ---: | ---: | ---: |
| [List extension](native-linux-list-extended-v1.md) | replace/init, rotate left | 3,399 | 44 | 4 |
| [Hlist](native-linux-hlist-v1.md) | head/node init, add head, delete/init, move, empty, unhashed | 8,407 | 65 | 4 |
| [List partition](native-linux-queue-partition-v1.md) | cut position, rotate to front | 2,833 | 62 | 5 |
| [Hlist insertion](native-linux-queue-partition-v1.md) | add before, add behind | 4,096 | 22 | 4 |
| **Total** | **13 exports** | **18,735** | **193** | **17** |

The [first independent campaign](../validation/native-linux-queue-contracts-v1-20261227/receipt.json)
adds 14,384 calls and the [second](../validation/native-linux-queue-partition-contracts-v1-20261227/receipt.json)
adds 16,212. Repeated earlier campaigns and incorrect-implementation calls are
excluded from the 49,331 total. All 18,735 primary saved records passed
fresh-process replay with zero new subject calls, loads or compilations.

The emitted text sections total 40,433 bytes. Full call-graph stack analysis
retains `3 * (body + 8) + 4096 <= 65536`; the largest required component
stack is 19,792 bytes. Each component was compiled twice with the pinned native
HIA compiler. The checks bind source reproduction, object metadata, prelink
admission, complete linked and loaded text, whole allocations, protected-memory
admission and saved observations.

Python generates HIA source and supplies independent models; the subject
operations execute compiled HIA machine code. List extension checks affected
reciprocal links. Hlist mutators and partition operations validate the complete
bounded owned chain. All APIs require stable exclusively owned storage and
explicit head/node roles. Concurrent publication and the Linux C raw-pointer
ABI retain separate obligations.

The [aggregate receipt](../validation/native-linux-queues-20261227/summary.json)
links every component receipt and implementation commit. Complete raw evidence
remains at the recorded execution-host paths; no portable raw archive is claimed.
Make targets and CI include all four families, saved replay, stack-record controls
and independent contracts. Commit `8f9f30db` also covers five transitively
imported VFS helpers in push/PR filters. The last inspected GitHub run was queued;
no hosted CI success is claimed.

## Follow-up integration

Typed F_SETFD, typed close-range cleanup and the PMM contiguous bitmap search
are saved on the [HIA candidate branch](https://github.com/TrillionniumFoundation/HeptaKernel/tree/hia/kernel-runtime-candidates-20261227).
Commit `10622d057fc22346d41f0e6c835231f8062c9fe8` contains 27 candidate
files verified by remote readback. Their source, model, graph and native
qualification states are recorded separately. The typed owner remains within the original 128-function limit;
close-range uses a separate provider and the retained owner refresh.

The flags r2 graph has a durable identity but no observed terminal result.
Remote shell and controller host-list requests timed out; local process
creation also failed. Unknown launches are recorded and have not been replayed.
Prepared follow-up code adds no execution credit to this delivery. The
candidate branch has its own CI entry for fresh qualification. Its first
[run 52120945631](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52120945631)
was confirmed queued against the candidate commit.

The final execution-access check (2026-12-27 14:15:23 UTC) returned the concrete
controller error `Tunnel-client has not been seen for 300 seconds`.
Local process creation still returned `No such file or directory`. The three
candidate jobs — typed flags, typed lifecycle and bitmap/PMM — all remained
`queued` with no conclusion. Native qualification therefore requires a restored
runtime tunnel or an executing CI runner. The candidate jobs and exact error
are preserved in the aggregate receipt.

## Whole-Linux boundary

The [coverage inventory](../compatibility/coverage.json), blob
`df921da71cb77340a0811f6e60d386a9a0dd44fe`, was directly recounted:

| Inventory | In progress | Not implemented | Total |
| --- | ---: | ---: | ---: |
| Whole-system gates | 13 | 4 | 17 |
| x86-64 syscall rows | 41 | 381 | 422 |
| Source-family obligations | 4 | 655 | 659 |

`full_rewrite_complete=false`, `inventory_complete=false` and acceptance
`HOLD` remain unchanged. The separate [runtime102 68/83 snapshot](full-hia-rewrite-progress-20261227-a51f.md)
describes bounded workflow evidence. This queue batch adds no guest boot or
default runtime adoption. The existing ready scheduler's atomic bitmap cannot
be replaced with sequential list stores without a new synchronization and
state-lifetime design.
