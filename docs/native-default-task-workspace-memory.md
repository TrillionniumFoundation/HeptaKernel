# Fixed workspace RAM admission: ordinary source candidate

This component is authored source only. Its two exports, three-object composition,
native stack bounds and behavior have not been compiled or executed. The source is
`src/default_task_workspace_memory.hepta`, SHA256
`5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b`. The exact ABI is
`compatibility/default-task-workspace-memory-abi.json`.

The component checks a necessary input-data precondition for a separately
versioned kernel workspace. It does not allocate that workspace, read or write its
physical addresses, install page-table entries, authenticate a boot event, or
grant a lease. Every physical-effect field in its completed record remains zero.

## Why this boundary exists

The original disk-init linker permits a kernel end at 0x5df000, while the current
physical observer also requires the end to be strictly below that address.
Reading the original 110 data/BSS storage directives and 21 assembly layout
assertions gives 860,160 aligned writable bytes when the writable segment begins
at its 0x400000 floor. That places the baseline end at 0x4d2000.

A second 122,880-byte context and the transition validator's separate
1,048,576-byte bundle need 1,171,456 bytes. The linker leaves 1,101,824 bytes,
a deficit of 69,632 bytes, or 17 pages. The strict observer's largest aligned end
is 0x5de000, leaving 1,097,728 bytes and a deficit of 18 pages. These are source
arithmetic under the stated writable-floor assumption, not a newly linked image
or a proof that all additional runtime roots fit.

The 4 MiB disk snapshot cannot simply become scratch: the existing final observer
still compares all of it to the original disk bytes. The original ELF envelope,
boot work, copy buffers and four stacks also retain their existing ownership and
observation contracts. This source changes none of them.

The concrete candidate is a 1 MiB ordinary workspace at
`[0x620000,0x720000)`, with two adjacent 4 KiB pages making the full proposed
reservation `[0x61f000,0x721000)`. All **258 pages** are checked. This range is
inside the existing split 6–8 MiB virtual window and the permanent PMM excluded
prefix. Being numerically inside an excluded prefix is not evidence that the
bytes are usable RAM, unoccupied by a loaded module, mapped, or exclusively owned.

In fact, the original copy page table has zero entries at indices 32 through
287. A future mapping contract must explicitly construct and bind those 256
supervisor, writable, NX leaves. The existing full 3,072-entry paging and loader
retirement checks would reject silently inserted leaves. They remain unchanged.

## Public interface

| Export | Roots | Result |
| --- | --- | --- |
| `native_default_task_workspace_admit` | read-only boot 16,384 bytes; mutable record 24,576 bytes | full u64 status |
| `native_default_task_workspace_check` | read-only boot 16,384 bytes; read-only record 24,576 bytes; mutable work 24,576 bytes | full u64 status |

Every length is exact. All declared views must have complete real allocations,
and every mutable root must be physically disjoint from the other roots. The
fixed physical numbers are only scalar packet data. An ordinary host harness
must use its own normal allocations and must never reinterpret 0x61f000 or
0x620000 as a host pointer.

The input boot view is the existing version-2 16,384-byte record. The complete
`dp_boot_valid` predicate and its helpers are retained by exact identifier
renames from the fixed pool-pair source. The predicate preserves the original
kernel bounds, duplicated header fields, map/module count bounds, original
low-memory reservation and version checks. It does not independently replay the
raw multiboot capture or certify the provenance of the supplied bytes.

## Whole original providers

The imported providers are the same complete ordinary implementations used by
the original disk boot memory owner:

- `src/e820_region.hepta` becomes `boot_native_e820`.
- `src/reservation_gate.hepta` becomes `boot_native_reservation`.

The only source adaptation is the original memory builder's v8-to-link-views
header, export and first-function-name transformation. The entire remainder of
each provider must reverse to the fixed original bytes. The ABI pins both full
original and adapted sources. It intentionally leaves native object hashes
pending; a later strict builder must separately reproduce and bind the complete
original objects, their complete text and metadata.

The expected graph has three objects, six ABI records, two external call sites
and four exports. These are source inventories, not measured native counts.
The original object capacity 24 and the fixed standalone stack rule remain:

```
required = 3 * (complete_export_bound + 8) + 4096 <= 65536
```

All four exported paths, including both complete providers, require the same
future whole-graph analysis. No stack allowance is inferred from the ordinary
buffer sizes.

## Exact packets and refusal order

Admission first checks both root shapes and then the complete original boot
header predicate. Those early refusals preserve the entire record, even if it
contains an older valid record. A nonzero return from this invocation never
authorizes use of an older READY value.

After that preflight, the component clears all 24,576 output bytes, copies all
16,384 boot bytes, and writes its fixed header. It then constructs the E820
packet and calls the original E820 provider. The reservation packet is only
constructed and called after E820 succeeds. An E820 failure leaves the entire
reservation request capacity, reply, unused view and invocation counter zero.

The E820 request is exactly `24 + 24*M` bytes:

```
[ reservation_base=6418432, pages=258, M ]
+ boot[3800 : 3800 + 24*M]
```

Here M is the original canonical count at boot offset 48, already bounded to
1..128. The unchanged E820 implementation retains its enabled/volatile RAM
classification, forbidden-overlap checks, entry validation and complete union
coverage algorithm.

The reservation request is exactly `32 + 16*(modules+1)` bytes:

```
[ reservation_base=6418432, pages=258, reserved_prefix_pages=0, modules+1 ]
+ boot[10016 : 10016 + 16*(modules+1)]
```

The copied list is the original boot record's `[0,1MiB)` reservation followed
by every module. It is **not** the PMM allocation policy's different
`[0,0xc01000)` exclusion. Substituting that permanent exclusion would correctly
make the workspace collide with itself. This component neither changes that
PMM exclusion nor changes the pair's modules-plus-one request contract.

For each provider the component ends all sibling loans, records the actual
u32 return with zero extension, and checks the u32 before consulting the reply. A successful protocol additionally requires the entire 16-byte reply to
be exactly `[u64 0, u64 258]`.

| Condition | Full u64 result interpreted as signed errno |
| --- | --- |
| Any public shape or original boot-header rejection | -22 |
| Original E820 return 5 | -12 |
| Original reservation return 5 | -16 |
| Any other nonzero original u32 | -22 |
| Original u32 zero but malformed complete reply | -5 |
| Complete valid record | 0 |

The original nonzero-return classification and E820-before-reservation order
are retained. Simultaneous insufficient RAM and module overlap therefore
reaches the E820 refusal first. The full-reply condition is an explicit
additional success-protocol check; it does not replace or reorder the original
nonzero return checks. Original raw u32 results and full replies remain in the
record even when the outer result is mapped to an errno.

## Fixed sibling views and exact provider lengths

The first source candidate, `267a07a1875687ca5a3a8bda1480d2cd7e62c72e`,
used a computed request length beside mutable reply and unused siblings from
the same record root. Independent source review found that this exceeds the
fixed disjoint profile's literal-range proof. No native compilation of that
candidate was claimed.

The corrected source follows the original boot memory call/invoke pattern.
Each `wm_*_run` borrows the three siblings using literal capacities:
3,096 or 1,072 bytes for the request, and 16 bytes each for reply and unused.
The new `wm_*_invoke` receives those independent roots, reads the existing
request count, then borrows only the exact request prefix before calling the
complete original provider. That inner loan ends first; the outer sibling
loans all end before parent status writes. The strict providers still receive
their exact lengths, never the capacity.

Only the two run functions change; 22 old functions remain byte-for-byte
identical and two invoke helpers are added. The count calculation now occurs
after the invocation counter store, reading the unchanged request count.
The admitted count bounds and exclusive-root requirement make this calculation
bounded and non-failing; it adds no branch or changed error priority.
Provider calls, parent writes, full replies, early/late failure states and
complete revalidation remain unchanged. Compiler rules and original negative
controls are not modified. The corrected source still awaits compilation.

## Complete record layout

| Offset | Size | Contents |
| ---: | ---: | --- |
| 0 | 256 | fixed header, raw returns, invocation counters and zero physical-effect fields |
| 256 | 16,384 | entire original boot input |
| 16,640 | 3,096 | E820 request capacity, with exact used-length view |
| 19,736 | 16 | complete E820 reply |
| 19,752 | 16 | original E820 unused view |
| 19,768 | 1,072 | reservation request capacity, with exact used-length view |
| 20,840 | 16 | complete reservation reply |
| 20,856 | 16 | original reservation unused view |
| 20,872 | 3,704 | zero padding |
| **End** | **24,576** | every byte participates in successful revalidation |

Unused request capacity is zero because the complete record was cleared before
staging. The two original unused arguments remain part of the recorded output.
The original provider bodies do not write them.

Header offsets 80 and 88 retain the original u32 results; 96 and 104 record the
invocation counters set immediately before their respective calls. Offset 112
holds this preparation's full-u64 result. Successful preparation writes the
complete flag at 120 and then the eight-byte `HKDWRM01` magic at zero last.
The magic's exact decimal u64 is `3544417922787330888`.

Offsets 128 through 184 stay zero: mapping activation, physical zero completion,
allocation authorization, lease, syscall completion, loader retirement, real
boot authentication and exclusive-BSP authentication. Reserved words and the
entire tail remain zero. The magic stores are ordinary byte stores, with no
atomic publication or concurrent-observer claim.

A late refusal preserves the actual private staging already performed,
including the full boot copy, E820 packet and result, and reservation packet
and result if that stage was reached. Its complete flag and magic remain zero.
There is no claimed rollback of this private work.

## Independent full revalidation

The check export performs, in order:

1. All three exact root shapes.
2. The same complete original boot-header predicate.
3. The five documented header words: magic, version, preparation result zero,
   complete flag one and record extent 24,576.
4. Equality of every byte of the saved 16,384-byte boot snapshot with the
   supplied current boot view.
5. Independent preparation into the distinct complete work root, using both
   original providers again.
6. Equality of **all 24,576 bytes** of the original record and recomputed work.

The header check is not authorization by itself. Other header words, all
packets, both raw replies, unused arguments, tails and padding are checked by
the final complete comparison. Changed snapshot bytes return -11 before any
work write. A malformed selected header word returns -5 before recomputation.
A later complete-record mismatch returns -5 after recomputation; the work root
may then contain a valid READY record. A provider failure during recomputation
retains its actual partial work and propagates that preparation result.

The boot and original record roots stay read-only throughout. Callers must keep
them stable and retain exclusive ownership of the work root for the whole
call. A matching copy of caller-provided boot bytes does not authenticate a
real boot, establish freshness against hardware, or grant a second physical
workspace owner.

## What a runtime adoption still needs

This source is only the RAM/module admission boundary. A future runtime must
independently bind the supplied boot root to the actual admitted boot
transition and bind the fixed candidate range against every loaded segment,
module, device/DMA range, retained root and all four stacks.

A new mapping profile must preserve complete original table checks while
explicitly proving the additional leaves, both tasks' actual CR3 mappings,
effective supervisor/NX permissions and the corresponding retirement and
invalidation sequence. It must not widen the old `av_numeric` limits or pass
this external buffer as a raw old zero/publisher root.

Exclusive workspace use requires a real kernel-private current-task and
continuation boundary, with no IRQ/fault reentry or task switch borrowing a
still-live proposal or recomputation root. A logical record or scalar phase
cannot establish those facts.

Finally, an ordinary PMM proposal still does not perform allocation, zeroing
or commit. Actual application must preserve per-page PMM result validation,
physical zero, retain, then the next page; complete owner/count/shadow checks;
real page-table publication/invalidation; and the live-state commit at the
end. The existing transition's zero-completed, publication, commit and syscall
completion fields remain zero.

No old linker, paging, immutable snapshot, retirement, privilege provider or
stack policy is changed by these three files. Mapping, lease/IF/current-task
binding, both CR3 roots, physical zero-before-retain and whole runtime fit remain
**OPEN**. The complete-kernel rewrite remains **HOLD**.

## Evidence and next qualification

The source checkpoint is `5259fec60fb57cf0ad609446f34ac7308419d79f`.
Authoring-only checks found 26 reachable, acyclic HIA functions, 67 blocks,
110 direct call sites, two external call sites and 16 explicitly closed loans.
All eight inherited helper bodies reverse byte-for-byte to their fixed source.
Constants were counted from exact lexical text: 255 integers and two booleans.
These checks used hosted JavaScript on text; they are not a compiler or native
qualification.

The next strict builder must preserve the original compiler/gate prerequisites,
double-compile and bind every complete object, inspect all four exported stack
paths and retain complete failure artifacts. Subsequent behavior qualification
must use only fully allocated ordinary buffers, complete payload/tail/guard
readback and actual call journals. It must cover preflight preservation,
E820-before-module refusal, complete snapshot freshness, and every late
private state. The complete original providers return their declared small
protocol constants. High-bit u32 provider replies are not reachable original
coverage and must not be manufactured by replacing a provider or modifying
machine code. Full-width comparison and zero-extension are bound by the
source; this checkpoint claims no executed high-bit provider response.
No fault, protected-memory, illegal-pointer or modified-machine-code
experiments are needed or authorized by this component.
