# Private terminal-table data candidate v1

This ordinary source produces the missing nonzero anonymous-table parent for
the versioned current-MM transfer. The original joint shadow has PD[1]=0.
The new candidate preserves that original and changes only PD[1] in a separate
complete two-page copy. It does not perform the hardware transition.

The five-word entry is
native_disk_init_exec_terminal_tables_v1(u64 current_admission_status,
readbuf context_122880, mutbuf work_522800) -> u64.

It calls the unchanged pending constructor once, passing the incoming full
current status and the same roots. That provider invokes the complete joint
bound gate and the actual eight-owner provider. Only this invocation's exact
zero return permits construction. No current success is inferred from a
receipt/report/magic, and no constant zero replaces the caller's actual status.

## Explicit workspace reservation

Intervals are half-open workspace byte offsets.

| Region | Interval | Owner |
| --- | --- | --- |
| Sole authoritative lease | [0,20480) | Original joint owner; preserved |
| Original bound bundle | [0,65536) | Original binder; preserved |
| Current observation | [65536,65600) | Original caller; preserved |
| Pending candidate | [65600,73792) | Unchanged pending provider |
| Pending staging | [73792,81984) | Unchanged pending provider |
| New terminal-table bundle | [81984,98368) | This source |
| Retired capture READY words | 123040 and 131912 | Preserved |
| Complete private packet | [132096,522800) | Original prepare; preserved |

The original caller has ended all capture/prepare loans and revoked both
capture READY words before this interval can be reused. The source author pins
that exact caller author and pending ABI. This explicitly reserves a new
interval within the completed capture prefix.

HKXTT001/version1 contains a 256-byte header, zero padding through relative
4096, a PD at relative 4096, a PT at relative 8192, and a wholly zero anonymous
table at relative 12288. All 8192 original shadow bytes are copied; only the
private PD[1] word changes. PD/PT destinations are unique lease PA[6]/PA[7].
The anonymous destination is the configured embedded kernel table selected by
(fresh pending exec_generation - 1) & 1. It is not a ninth allocated frame.

## Exact geometry and generation

Six full original planner functions are retained by a reversible private-prefix
rename: ac_config, ac_numeric, ac_disjoint, ac_state, ac_table_matches, ac_read.
They preserve bootstrap numeric bounds, configured self/table relationships,
history/book generation, old active parity, and all 512 old active-table entries.
The new producer additionally requires configured pool and claim addresses to
equal the same context base plus 40960 and 53312 respectively.

The exact pending provider derives exec_generation as old book generation plus
one, rejects wrap, copies the eight-frame record from this lease, and validates
the full pending ownership using the real current-MM owner. The future table
is therefore opposite the old active table. Its PA is derived from admitted
configuration; no arbitrary parent PA parameter exists.

The header binds old/new generation, active indices, roots, table addresses,
selected target and both prospective parent values. These remain comparison
data, with no allocation, release or publication authority.

## Current return, refusal and lifetime

Incorrect descriptor extents return -22 with zero payload access. Accepted
extents clear the entire new output before calling the pending provider.
Every nonzero provider result is forwarded as a complete u64. Invalid original
configuration/history/active table returns -22 while the new output remains
zero. A successful pending candidate can remain private after this later
refusal; it cannot override this entry's nonzero current return.

Success writes the new private magic last. All loans end. Live context has zero
writes; local stores stay in the new output; only the unchanged pending provider
writes its candidate/staging. Root residency/disjointness, actual current status
provenance, one authoritative lease and continuous exclusive nonreentrant
ownership remain external caller obligations. Numeric bytes cannot establish
physical provenance or exclude CPU, DMA or interrupt interference.

## Separate hardware terminal still required

This source neither accesses physical frames nor publishes live context,
anonymous tables, PML4/PDPT/CR3 or a syscall frame. A separately qualified
terminal must materialize six user pages, both table frames and the selected
inactive embedded anonymous table; authenticate actual topology; publish the
intended parent; retire both low/high shared-PDPT aliases and relevant
global/non-global TLB entries; settle old initial/anonymous/heap owners; consume
the single lease; update history/book; and only then admit committed phase2.

The terminal must retain the allowed FD/pin/NONBLOCK changes and syscall-frame
lifetime. It cannot copy the packet's entire old after_context over current PMM.
The existing owner/planner/transfer, old shadow, default, profiles, pins and
allowlists remain unchanged. Source ABI remains SOURCE_ONLY; separate evidence
may establish only its actual source-data or compiler scope. Full graph stack,
runtime adoption, hardware publication and full Linux acceptance remain HOLD.

## Fixed disjoint-borrow compilation

The first observed original-compiler invocation rejected the initial source with exit 2 and empty output. Its exact source and failure remain in the separate static evidence. The correction is confined to `xtt_old_mm`: the unchanged history helper receives a third, literal `context[0:12288]` read-only loan alongside the nonoverlapping pool and claim loans, and active index 0/1 selects two literal table ranges. The parent is never passed while its child loans are live. The original helper bodies and their complete inverse assertions remain unchanged.

The corrected 46,647-byte source was compiled twice by the fixed original disjoint compiler, with identical 31,208-byte ELF64 objects. Its only ordinary import is the existing pending constructor. This closes the observed frontend refusal; it does not establish a linked graph, whole-graph stack proof, runtime qualification, hardware publication, or new Linux compatibility. Source-data execution is recorded separately when actually completed. The earlier reset attempt retains UNKNOWN status.
