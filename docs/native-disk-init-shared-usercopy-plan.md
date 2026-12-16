# Ordinary shared user-copy planner v2

This component plans intervals from an exclusively owned serialized snapshot.
It does not copy user bytes, dereference the physical frame numbers in that
snapshot, read the live heap page table, or activate a syscall route. A build
or host receipt for this component is not a runtime qualification. Full Linux
acceptance remains **HOLD**.

The machine-readable contract is
[the shared planner ABI](../compatibility/disk-init-shared-usercopy-plan-abi.json).
The source is emitted by
[the author](../tools/author_disk_init_shared_usercopy_plan.py) and compiled by
the pinned ordinary disjoint HIA toolchain. Its only external call targets the
unchanged [combined ownership guard](native-disk-init-combined-ownership.md).

## Roots and ownership

The export is:

~~~text
native_disk_init_shared_usercopy_plan(
    request: readbuf[64],
    owners: readbuf[65600],
    plan: mutbuf[192]
) -> u64
~~~

The expected closed ordinary graph contains the planner and the combined guard:
two native objects, three ABI records, and one external call resolved inside
the graph. The builder rereads their exact source, native text, metadata,
relocation, compiler, and linker identities. It does not invoke the planner.

The owner envelope retains its existing total size. Relevant offsets are
relative to its beginning:

| Region | Offset | Bytes |
| --- | ---: | ---: |
| VM context | 0 | 40,960 |
| Logical HIABRK01 state | 752 | 64 |
| Official PMM metadata capacity | 4,096 | 4,096 |
| Anonymous HKVM0001 book | 8,192 | 544 |
| Heap HKVM0001 book | 8,736 | 544 |
| Combined ownership view | 4,096 | 5,184 |
| Anonymous table A | 32,768 | 4,096 |
| Anonymous table B | 36,864 | 4,096 |
| Original pool root | 40,960 | 12,288 |
| Paging header | 53,248 | 64 |
| Retained six-frame claim | 53,312 | 12,288 |

Configuration HKVMC002/version 2 binds the added heap offsets while retaining
the original image, pool, page, copy-pair, and anonymous-table geometry.
Publication HKVMR002/version 2 keeps the anonymous history and adds the global
mapping epoch at offset 360 and heap live-page count at offset 368.

Both books retain 64 logical slots. The combined guard reconciles one occupied
PMM set against the six retained frames and every nonzero slot in both books.
It rejects duplicate ownership, changed pool geometry, and bitmap/free-count
disagreements. The additional logical slots do not create physical capacity.
Publication free pages at offset 312 describe the total remaining physical
capacity after both books.

## Mapping epoch and byte-state epoch

The independent book generations are nonzero. The global identity is:

~~~text
global_mapping_epoch = anonymous_generation + (heap_generation - 1)
anonymous_generation <= UINT64_MAX - (heap_generation - 1)
~~~

The second condition is checked before accepting the sum. Read-only planning
accepts a global epoch of UINT64_MAX when all other state invariants hold.
This includes the boundary pairs (UINT64_MAX, 1) and (1, UINT64_MAX); a book
at generation one must still satisfy its initial-state rules. Overflowing
pairs are refused even if their wrapped sum matches the publication word.

Anonymous table selection remains:

~~~text
active_anonymous_table = (anonymous_generation - 1) & 1
~~~

Heap-only changes therefore advance the global identity without selecting a
different anonymous table. A byte-only break change advances the HIABRK01
state epoch without changing either book or the global mapping epoch. The
heap book generation must not exceed that byte-state epoch.

This separation matters when a heap page is released and later reissued with
the same virtual address and physical frame. Its page tuple can repeat while
its global mapping identity changes. The host campaign compares actual saved
planner outputs for this case. It does not exercise a privileged consumer or
establish that such a consumer rejects an old plan.

A future coordinator must refuse a mapping or permission publication that
would exhaust or wrap the global counter before its effects. Byte-state
mutation has its own epoch rule. This read-only planner neither advances
these counters nor qualifies those mutation paths.

## Heap and interval admission

The unchanged logical-state validator is retained, followed by the fixed
backend bindings: minimum and arena start 0x40008000, exclusive arena end
0x40048000, and current break within the resource byte ceiling. The heap book
must contain exactly the occupied prefix

~~~text
ceil((current_break - 0x40008000) / 4096)
~~~

with a zero tail. Generation one requires an empty heap and the initial break.
The publication count, logical extent, book, and combined PMM ownership must
agree.

Heap segments use owner kind 2, slot indices 0 through 63, and expected PTE
physical_frame | NX | 7. Access within the final owned page can extend beyond
the exact byte break; the planner describes page permissions. It retains the
existing initial code/data permissions, initial holes, and anonymous
NONE/RO/RW behavior. Anonymous access/dirty history is accepted under the
existing mask and removed from the expected PTE in the output.

Request HKUCQ001/version 1 remains 64 bytes and admits at most 4,096 bytes.
Owner admission precedes even a zero-count address check. A valid zero-count
request publishes an empty plan without interpreting the address. A positive
request publishes the maximal permitted prefix across at most two segments.
A hole, denied page, or window boundary can shorten that prefix. Rejection
preserves all 192 output bytes; successful publication replaces the complete
output and writes its magic last.

Output is HKUCP002/version 2. Its word at offset 56 carries the global mapping
epoch. A future consumer must bind this version and global identity; the
older anonymous-only HKUCP001 generation is insufficient.

## Actual PT0 remains a consumer obligation

The owner envelope does not contain the live PT0 at paging-root plus 20,480.
The planner derives expected initial and heap mappings from the retained
claim and heap book. It observes the serialized active anonymous table only.
The context scratch region at offset 20,480 is not evidence of the external
heap PT0.

A runtime consumer must authenticate actual root storage and nonaliasing,
revalidate the current global epoch and owners, and compare actual PT0
permissions/frame identity for initial and heap pages before any physical
transfer. It must also preserve the existing anonymous-table checks. None
of those privileged observations, transfers, concurrency rules, or failure
paths is qualified by the ordinary host campaign.

## Qualification evidence

[The host harness](../tests/test_disk_init_shared_usercopy_plan.py) uses
separate, fully allocated host buffers, including complete storage for
rejected root shapes. Physical numbers remain ordinary data. It calls
the compiled planner entry, compares every input/output byte, and
retains actual allocation spans and guard bytes from snapshots immediately
before and after each call.

The authored campaign expects 1,569 normal returns: 1,306 successes, 204
owner/state refusals (-5), 25 positive-address refusals (-14), and 34
shape/request refusals (-22). These are static campaign expectations, not
observed results. A successful exact-source receipt must establish the actual
counts. The existing finite planner cases are adapted to v2 with an empty
heap; there are no side-by-side calls to the old native planner.

Coverage adds every heap slot, prefix and ownership inconsistencies, unchanged
physical-capacity boundaries, readable maximum epochs, derived-sum overflow,
independent anonymous parity, same-frame reissue identity, byte-only changes,
and 49 joint lifetime snapshots. The lifetime snapshots come from a Python
set/interval model. They are not native allocation or mapping transactions.

The trace stores complete before/after root payloads and their identities.
For each root it records the actual prefix and suffix guards together as
64 bytes, before and after the call, plus the numeric allocated and payload
spans. All three allocated spans must be disjoint. A separate recorder can
regenerate the authored cases and check those saved observations without
calling any native entry. Such replay verifies the saved transcript; it does
not observe the original process's current memory.

Fresh qualification uses:

~~~sh
python3 -B tools/author_disk_init_shared_usercopy_plan.py --check
python3 -I -S -B tests/test_disk_init_shared_usercopy_plan.py \
  --core-compiler CORE_COMPILER \
  --views-compiler-dir VIEWS_COMPILER_DIRECTORY \
  --disjoint-compiler-dir DISJOINT_COMPILER_DIRECTORY \
  --output FRESH_OUTPUT_DIRECTORY
~~~

Run these commands from the repository root. A harness can alternatively
consume an exact verified build with
--build-report. The build and host reports must retain their distinct entry
counts: the builder invokes no planner entry, and the host report records
the calls it actually observed.

Composed transitive-stack qualification remains a separate gate before any
runtime composition. This component alone establishes no physical access,
syscall behavior, guest boot, SMP behavior, whole-state atomicity, or complete
Linux compatibility.
