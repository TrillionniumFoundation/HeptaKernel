# Versioned owner-facing selected-return data plan

Status: **ordinary SOURCE and complete original raw review passed; physical integration remains open**.

This independent component consumes a1960-byte aggregate and a464-byte owner
binding, produces the unchanged304-byte selected-return request, and returns a
numeric physical-frame candidate. It performs ordinary buffer reads and writes.
It does not perform an interrupt return, physical loads/CAS, park/take,
publication, context installation, quiescence, or resource reclamation.

## Actual interfaces and their order

The pinned owner component is
`12d96b77abf8df12e00cde4ab5b653dda228024f`. Its actual assembly caller is
`e0186c31a62bdd4698a7b7db7b11160d94a7f8d4`, with explicit linker aliases in
`601f81ccb19e5516617312efaae2ba6eaca1a3a5`. These sources were read only.

1. `hia_select_parked_slot` calls owner f4 with the **old** generation.
   Even selects physical slot1; odd selects physical slot0. The return is a
   **cell address**, not a frame address.
2. The caller loads the chosen cell and preserves its frame address.
3. `hia_switch_frames` calls f2 to park the source and consume the target.
   Its existing rollback and poisoned-state outcomes are separate requirements.
4. `hia_publish_owner` calls f3 to compare the exact old generation and publish
   old+1 after checking the parked source and empty target.
5. The caller returns the cached frame after its separate interrupt duties.

The later literal `call f4` in the fixture is another object's timer EOI.
It must not be confused with owner f4, which was renamed.

Old f3 permits MAX-1→MAX. Old f4 refuses MAX. This new protocol handles normal
continuable transfers only: old≤MAX-2 and next=old+1. It does not redefine the
old functions. An owner that reaches exhaustion must stop normal switching and
use an independently authenticated new namespace; wrapping or resetting a live
generation is not permitted.

## Three different address roles

The frozen304-byte request retains a logical snapshot address:
`aggregate_base + 320` or `aggregate_base + 480`. The new binding separately
names two slot-cell addresses and two physical stack-frame addresses.

The original aggregate resource words at A1784 and A1800 are the inherited
**syscall stack top** and **IRQ stack top**. They are not a parent/child stack
pair. This is explicit in the retained TLS ABI
`ef880ecfc24d5f181bbecab24ca5519a31e3ee6b`.
The new physical slot0/slot1 windows are therefore new, separately supplied
bindings. No implicit equality to those old words is imposed.

Each physical frame must fit completely in its declared
`[top-16376, top)` window. The two windows must be disjoint. Top is strictly
greater than16376 and at most1GiB. Cells and frames are8-aligned; the three
owner/slot cells are nonzero, distinct, below1GiB and outside both windows.

These numerical checks do not establish mapping permissions or ownership.

## Binding format

All fields are little-endian full u64. The detailed ABI lists every offset.

- Bytes0..159 contain HOSPLAN1/version1, expected and observed dispatch
  generation, expected and observed binding epoch, owner/slot-cell addresses,
  an explicit bijection from physical slots to logical parent/child slots,
  both physical frames and stack tops, observed cell values, next generation,
  and two zero reserved words.
- Bytes160..463 contain the exact18-word request and full160-byte frame image.

The expected lanes come from a retained versioned owner ticket. The observed
lanes must be populated by the actual owner from fresh protected state.
Equality of two ordinary integers is not evidence that either lane has that
origin. The new binding epoch is an independent nonzero namespace; it is not
aggregate revision, registry epoch, incarnation, TLS owner epoch, or TLS
generation. This component neither creates nor advances it.

Before handoff, the active physical slot (`old&1`) must be represented as
empty, and the other slot must contain its supplied physical frame. The chosen
physical slot's explicit logical mapping must match the aggregate selection.

The embedded request must match every current logical field: revision,
registry epoch, selected slot, PID/incarnation, TLS owner epoch/generation,
aggregate/context/frame address, CR3, active GS, FS, GS, CPU/reserved and every
frame byte. This protects the data contract against stale or mismatched
material when the caller supplies authentic inputs. It is not physical
authentication.

## HIA execution contract

The new independent public signature is:

`native_task_owner_selected_plan_v1(a:readbuf1960, b:readbuf464, out:mutbuf304) -> u64`

The mutable output must be disjoint from both readonly roots. SOURCE capability
admission must reject readonly or overlapping output before function entry;
no native dynamic alias errno check is claimed.

All new ordinary checks and the readonly range loan finish before calling the
unchanged constructor. That constructor performs its original full aggregate
and selected-task/TLS validation before writing. Success writes exactly304
bytes in the original order0..303. Ordinary refusal writes zero bytes and
preserves prior output. Exceptional or partial completion never qualifies a
plan and must be discarded.

The new component preserves all22 original functions byte-for-byte and adds
four functions. The complete parent inverse is provided. Parent/default
canonical files are not edited. No opcode or compiler limit is added.

Static size is129820 bytes,26 functions,194 blocks and3038 textual
instructions. All blocks remain≤64 instructions; the largest physical block
parameter count is7≤16. The new public signature uses6 physical words.
The conservative per-call upper bound is32917 instructions,1728 blocks,
4200 loads and304 stores. Original65536/8192 fuel and4-frame limits remain.
The planner uses all4 frames; it and the4-frame gate must be independent
entrypoints. The standalone constructor remains3 frames.

These are source-structure bounds, not actual VM/native measurements.

## Real owner work still missing

A future authenticated owner adapter must establish the slot/logical identity
map and its nonrecycled namespace, capture actual generation/cells/frames,
match the selected context/TLS owners, and keep the whole handoff stable under
its real synchronization. It must preserve the actual selector→load→park/take
→owner-CAS order and all failure/rollback rules.

After that, the selected-return owner still has to install or verify the real
CR3/TSS/GS/TLS and selected-frame requirements. The existing bounded kernel
fixture does not automatically establish the new aggregate's CPL3/context
relationship. The old1408-byte default callback and its receipts cannot consume
this1960-byte aggregate or substitute for this missing owner integration.

No boolean, byte image, ordinary receipt, or success return from this component
proves quiescence, physical release, allocation, mapping, TLB/reference
draining, or hardware completion. Authentic pre-child accounting history is
still required; merged maxrss is not inverted to invent it.

## Finite data and validation status

The fixture contains338 reference-data cases:71 planned successful data plans,
262 ordinary refusals and5 SOURCE argument-admission refusals. It retains all
58 successful and39 ordinary-refusal constructor inputs, adds full-u64 and
same-parity generation cases, all18 request-word mutations, every one of160
frame-byte mutations, exact geometry boundaries and mutable-view cases.

The first unexecuted draft used `top>=16376`; a direct comparison with actual
f2 found the exact-boundary mismatch. That original draft and witness are
preserved. The corrected component uses `top>16376`, with explicit rejection
at16376 and acceptance of the first positive window at16384.

A deliberately accepted data-only case changes the numeric physical address
while retaining equal frame bytes. Its purpose is to make the provenance limit
reviewable: authentic physical association is an external owner obligation.

The original core package above was static and unexecuted. The subsequent
ordinary SOURCE qualification is recorded below against the same full core,
ABI and fixture bytes.

## First actual SOURCE qualification

The frozen component and driver passed one ordinary SOURCE execution with three tests. All338 owner-plan attempts were retained:71 successful plans,262 ordinary refusals and5 pre-entry argument refusals. Each success received one separate unchanged gate call, producing404 actual VM calls and returns and409 rows in each original log. The plan returned its numeric physical-frame candidate; the gate independently returned the logical frame address.

The run recorded21,584 byte stores, exactly304 for each success, and427 balanced loans. All25 observer mutation controls were rejected. Root verified1,084 report checks,24 process-original checks, all five input files, four critical outputs, thirteen durable process files, and exact original wide-integer lexemes. The producer was started once and was not retried.

Complete independent review of both original raw streams has passed: 37,267,376 bytes and 818 rows from the existing SOURCE run. The reader verified all 338 plans, 71 successful plans, 262 ordinary refusals, 5 admission refusals and 71 retained-gate postconditions. Physical binding provenance, live owner transactions, native/guest qualification and default-runtime integration remain open.

See [the canonical SOURCE qualification](../compatibility/task-owner-selected-plan-v1-source-qualification.json) and [the runnable SOURCE driver](../tests/task_owner_selected_plan_source_v1.py).

## Complete original raw review — checkpoint 245

The full reader passed 1,365 checks. Root receipt acceptance passed 1,491 checks, restoring 20 original Git operations and 40 serialized request/response strings. It verified 14 callback GETs, 12 binary CREATE acknowledgements and 64 original captured pages. Receipt acceptance performed no second decompression or raw semantic run.

The first reader attempt stopped before any callback or raw consumption because a metadata schema literal differed from the recorded capsule. A one-literal correction with a complete parent inverse enabled one successful full replay. Both attempts and the separate archive-status transport recovery remain in the record. Observations has 11 actually created compressed parts and a computed whole identity; checks has one actually created part.

Complete inputs and original records are mapped in [checkpoint 245](../validation/x86-owner-binding-capture-v1/checkpoint-245/row-map.json); see its [replay instructions](../validation/x86-owner-binding-capture-v1/checkpoint-245/REPLAY.md).
