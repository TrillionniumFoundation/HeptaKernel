# Bounded ordinary heap plan and finish

This component adds a private, ordinary HIA transaction plan for a future
`brk(12)` owner. It computes byte-granular break changes and the exact page span
which a separate trusted backend would have to grow or shrink. Its finish entry
recomputes the complete plan and changes only the logical break and its epoch.

**The default runtime still has no new syscall 12 route from this component.**
No physical page is allocated, released, cleared, or published here. A caller's
zero backend outcome is an input to the private protocol; it is not evidence
that any hardware transaction happened. The standalone component, its legal
buffer campaign, and its source controls must be qualified before any native
execution is claimed. Runtime integration remains a separate obligation.

## The concrete existing gap

At the pinned HeptaKernel audit base
`84d9f2833b1a9f72898c668914f0ad47a4a13c52`,
`compatibility/coverage.json` lists syscall 12 as `NOT_IMPLEMENTED`.
The actual number selector in
[`src/disk_init_vm_frame.hepta`](../src/disk_init_vm_frame.hepta)
routes only 9, 10, and 11 to the anonymous VM coordinator. Other numbers go to
the existing ordinary frame bridge. This is a source audit, not a new observed
syscall result.

Several difficult backend operations already have owners:

| Existing owner | Work that the new planner does not duplicate |
| --- | --- |
| `disk_init_arena_pmm.hepta` | Bounded physical frame allocation and release |
| `disk_init_anon_map.hepta` | The existing 544-byte mapping book and its transitions |
| `disk_init_anon_ownership.hepta` | Physical owner and retained initial-frame checks |
| `disk_init_anon_shadow.hepta` | Construction and validation of an inactive page table |
| `disk_init_anon_zero.hepta` | Privileged physical zeroing |
| `disk_init_anon_publish.hepta` | Privileged page-table publication and reload |
| `disk_init_vm_frame.hepta` | Current transaction staging, provider composition, and 9/10/11 routing |

The current map admission requires address zero and flags 34, then finds the
first available run in `[0x40200000, 0x40240000)`. A heap increase needs an exact
span beginning at the old aligned break. Treating it as the old first-fit mmap
request would not prove that the returned pages extend the heap.

The executable's initial data/BSS break is also not automatically in that
anonymous window. This work does not relocate the ELF heap or enlarge that
window. A later coordinator must bind the real process's initial break,
exclusive heap arena, resource ceiling, exact fixed-span admission, and the
original backend's ownership/publication evidence.

## Linux source baseline

The semantic reference is the repository's
[`compatibility/linux-source-lock.json`](../compatibility/linux-source-lock.json):
Linux **7.3.4**, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The inspected primary files are:

| File at the pinned commit | Git blob | UTF-8 bytes | SHA-256 |
| --- | --- | ---: | --- |
| [`mm/mmap.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c) | `4bf26b0f1e6e36dc089cfa8abd90b015a943fd77` | 51,299 | `8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb` |
| [`arch/x86/include/asm/page_64.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64.h) | `1895c207f629a1b49e07df2b7022102f4e946ff6` | 4,916 | `0d0d8b7e1c8701be6e3492dbd9e9df8ad9e6b064c8dc45353f29142d29b9df20` |

The selected `SYSCALL_DEFINE1(brk)` behavior checks the byte request against
the minimum and resource limit before page alignment. An adjustment within the
same aligned page still updates the byte break. Growth and shrink work on
aligned endpoints. Successful requests return the requested break; the ordinary
refusal exit restores and returns the old break.

This is a bounded subset. The pinned implementation can separately return
`-EINTR` when its killable mmap lock cannot be acquired. Its minimum can depend
on `CONFIG_COMPAT_BRK`; it also performs resource-accounting, VMA/stack-gap,
locking, population, and userfaultfd work. None of those operations is
implemented or executed by this component.

For the admitted four-level x86-64 policy, `task_size_max()` gives
`(1 << 47) - 4096 = 0x7ffffffff000`. This is an outer scalar limit, not a heap
allocation. Every plan is further constrained by an explicit, smaller,
exclusive heap arena and a byte resource ceiling. LA57 is outside this
contract. The resource ceiling is supplied by a future trusted owner; the
planner does not itself compute `RLIMIT_DATA`.

## Public interface

The source uses the released ordinary
`hepta.hia.program.disjoint.v1` profile. Both exports have five machine
argument words. There are no imports, raw privileged instructions, address
extraction operations, or physical providers in this object.

| Export | Roots and scalar | Result |
| --- | --- | --- |
| `native_disk_init_brk_plan` | `state: readbuf[64]`, `plan: mutbuf[128]`, `requested: u64` | Zero for a well-formed protocol request, including query or a planned refusal |
| `native_disk_init_brk_finish` | `state: mutbuf[64]`, `plan: readbuf[128]`, `outcome: u64` | Requested/old break for a valid plan; private status for malformed input |

Both exact root lengths are checked before payload access. Wrong shapes return
the full 64-bit representation of `-22`; invalid state or a mismatched plan
returns full `-5`. Both failures leave all owned input/output payload bytes
unchanged. These are private protocol statuses and are not newly routed Linux
syscall results.

The two complete roots must be allocated, resident, stable, and disjoint from
one another and from active native frames. Scalar addresses are never
dereferenced. The host campaign allocates every declared extent, including
the longer shapes used for bounded source-control witnesses.

## State: 64 bytes

Every field is an unsigned little-endian 64-bit word.

| Offset | Field | Admission rule |
| ---: | --- | --- |
| 0 | Magic | Eight bytes `HIABRK01` |
| 8 | Version | 1 |
| 16 | Epoch | 1 through `UINT64_MAX`; never wraps |
| 24 | Minimum byte break | In the exclusive heap arena |
| 32 | Current byte break | At least the minimum and no greater than the byte ceiling |
| 40 | Resource byte ceiling | No greater than the exclusive arena end |
| 48 | Heap arena start | Page-aligned, at least 4096 |
| 56 | Heap arena end | Page-aligned, strictly above the start, at or below the admitted task limit |

The arena contains at most 64 pages. This matches the finite scope being
prepared for the existing anonymous VM owners; it changes no provider
capacity, compiler limit, stack reservation, or runtime page-table policy.

The required ordering is:

```text
arena_start <= minimum_break <= current_break <= resource_byte_limit <= arena_end
```

The geometry is checked as ordinary integer data. Those checks do not
authenticate physical ownership, establish that pages are mapped, or establish
that the old anonymous backend supports this particular arena. The trusted
caller must derive and bind the real arena and byte ceiling before use.

A state at the maximum epoch remains valid for queries, refusals, and a request
equal to the current break. It refuses any change. This finite anti-replay
policy is explicit; epoch exhaustion is not represented as successful wrap to
zero.

## Plan: 128 bytes

Planning fills every word while preserving all 64 state bytes.

| Offset | Field |
| ---: | --- |
| 0 | Magic: eight bytes `HIABRP01` |
| 8 | Version: 1 |
| 16 | Original full-width requested break |
| 24 | Decision |
| 32 | Proposed result break |
| 40 | Old aligned page end |
| 48 | New aligned page end |
| 56 | Start of the changed page span, or zero |
| 64 | Changed span bytes |
| 72 | Changed span pages |
| 80 | Expected epoch |
| 88 | Expected minimum byte break |
| 96 | Expected current byte break |
| 104 | Expected resource byte ceiling |
| 112 | Expected heap arena start |
| 120 | Expected heap arena end |

Decisions are `query=0`, `same_page=1`, `grow=2`, `shrink=3`, and
`refused=4`.

A zero request selects query. A nonzero request below the minimum, above the
byte ceiling, or changing a state at the last epoch selects refused. Query and
refused plans carry the old break as their result. Bounds are checked before
rounding; a byte request past a nonaligned resource ceiling is refused even
when it shares the same aligned endpoint.

For a request within bounds:

- If the aligned endpoints match, the changed page span is empty. The byte
  break may still change.
- Growth describes `[PAGE_ALIGN(old), PAGE_ALIGN(requested))`.
- Shrink describes `[PAGE_ALIGN(requested), PAGE_ALIGN(old))`, retaining the
  partially used final page.

Empty spans have zero start, byte count, and page count. All arithmetic that
can reach a valid plan is bounded by the admitted arena before page rounding.
An arbitrary high request, including `UINT64_MAX`, is retained in the request
word but selects refusal without wrapping into an admitted low address.

## Finish and the backend boundary

Finish validates the state and recomputes all 16 expected plan words from the
current state and the recorded request. It compares the complete plan before
any state write. Changing an epoch, minimum, current break, ceiling, arena,
decision, endpoint, span, or result cannot be accepted merely because another
word still looks plausible.

This is a freshness and consistency check, not cryptographic authentication.
A newly constructed internally consistent plan is still only a plan. The
caller owns the authority to decide whether a backend operation actually
completed.

For a matching plan:

- Every nonzero 64-bit outcome returns the old break and preserves the complete
  state. Values with low 32 bits zero, including `1 << 32` and `1 << 63`,
  remain failures.
- A zero outcome with an unchanged target returns the old break without
  advancing the epoch.
- A zero outcome with a changed target writes the new byte break and then
  advances the epoch by exactly one. Only state bytes `[16,24)` and
  `[32,40)` change; the other 48 bytes and the entire plan remain unchanged.
- Reusing a plan after a changed successful finish fails its epoch/state
  comparison.

Before passing zero for a page-changing plan, a future trusted coordinator
must have committed exactly that plan through authenticated physical owners,
zeroing, inactive-table construction, and the required publication/reload.
For a backend failure, that backend must itself retain or restore its old
physical state. The planner cannot undo external writes and makes no rollback
claim for them.

The owner must keep exclusive, nonreentrant custody through planning, backend
work, and finish. The byte stores are not claimed to be atomic field updates.
The host observes only final state after normal returns; it does not establish
intermediate publication order or asynchronous visibility.

## Build and ordinary host qualification

Build with the existing released core and disjoint compilers:

```sh
python3 -B tests/disk_init_brk_plan_build_support.py \
  --core-compiler build/core/native-compiler \
  --disjoint-compiler-dir build/disjoint \
  --output build/disk-init-brk-plan

python3 -B tests/test_disk_init_brk_plan.py \
  --native-report build/disk-init-brk-plan/report.json \
  --output build/disk-init-brk-plan-host
```

The builder performs two identical empty-`PATH` native compilations, checks
both public signatures and the complete ordinary ABI metadata, and submits the
one-object/two-record/zero-relocation inventory to the unchanged native gate
with capacity 24. Both export wrappers must belong to the same complete
original object text in the linked library. Its stack result is a standalone
measurement under the existing policy; it is not a kernel syscall-stack proof.

The independent host model uses Python integers and packed bytes rather than
observed native results. Its inventory includes:

- Low, ELF-like, old-anonymous-window, above-32-bit, and last-four-level arenas;
  epoch 1, 2, next-to-last, and last; exact and nonaligned byte ceilings.
- Minimum, current, page-end, ceiling, and arena-end neighbors; all 64 request
  bits and all 64 nonzero outcome bits; seeded random scalar cases.
- Query, unchanged request, same-page changes, growth, shrink, full 64-page
  spans, nonzero backend outcomes, and epoch exhaustion.
- Every plan word altered independently, changed state snapshots, malformed
  state words, and both exact-shape gates.
- Two same-allocation sequences covering successful change, stale replay,
  failed backend outcome, shrink, query, and exhausted epochs.

There are 38 authored source controls. Each has an original witness and must
compile twice, retain the same two ordinary public ABI records, link without
imports, return normally, preserve guards, and produce a different terminal
result or payload. They cover shape acceptance, state admission, byte limits,
page geometry, complete plan production/validation, full-width outcomes, and
the exact commit fields. A compiler refusal, trap, or missing normal return
does not count as a detected semantic control.

These controls operate on complete legal allocations. They do not alter
machine code, protect pages, execute kernel images, or trigger faults. The
source variants remain separate artifacts; the original object and sources
are read back unchanged.

The campaign saves its fresh seed, complete case inventory, before/return
journal, full guarded roots, compiled variants, command outputs, source/tool
identities, and artifact hashes. A separate readback reconstructs the inventory
and independently recomputes every original expected return and root state,
including same-allocation continuity. Counts in the final receipt are derived
from the recorded calls. No native calls are added by replay.

The intended receipt schema is
`heptakernel.disk-init-brk-plan-host.v1`. A successful ordinary campaign would
still report physical backend calls, Linux brk calls, privileged host calls,
and guest executions as zero. It would leave physical commit, syscall 12,
runtime integration, and full Linux acceptance unqualified.

## Dedicated CI receipt

The dedicated workflow is [`native-hia-brk-plan.yml`](../.github/workflows/native-hia-brk-plan.yml).
It reproduces the five existing released Core, kernel, views, subviews, and
disjoint compiler locks before building this ordinary object. Its source
preflight parses the new Python files and checks the HIA digest, pinned Linux
commit, and both complete retained primary-source blobs. It introduces no
compiler profile or replacement native gate.

The two primary files are retained under
`tests/linux_reference/brk_locked/`; the builder checks their complete byte
counts, SHA-256 values, and Git blob identities against the contract and includes
them in its exact source-input closure.

Only after the component build, host campaign, original-file rereads, and
independent journal replay succeed does `tests/record_brk_plan_ci.py` write a
`heptakernel.disk-init-brk-plan-host-ci.v1` PASS receipt. The recorder derives
all call totals and classifications from completed records, checks each of the
38 normal-return control observations, and retains explicit zero backend,
Linux syscall, privileged host, guest, and deliberate-fault counts. It does not
convert a static source checkpoint or planned inventory into execution credit.

Every run retains compiler receipts, native objects, both full roots and their
guards, the seed and case inventory, all source-control compilations and linked
libraries, command logs, source/contract/reference files, host replay, and the
final source-bound CI receipt. Own-ref concurrency applies only to this
workflow's ref. Runtime and physical heap integration remain pending even
when this ordinary CI campaign passes.
