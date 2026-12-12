# Native publication of the fixed init address space

`src/disk_init_user_paging.hepta` owns the page-table policy that connects the
fixed init program and resident copy window to the bootstrap address space.
Its native export is `native_disk_init_user_paging`, using the existing locked
borrowed-view compiler. The implementation has no external imports and emits
ordinary native memory operations. It neither executes a privileged instruction
nor asks an assembly helper to choose addresses or permission bits.

The publication boundary follows successful native boot-memory admission,
PMM initialization and the [native six-page claim](native-disk-init-user-memory-claim.md), and
precedes device initialization and use of the copy alias. The architecture
bootstrap retains the supervisor identity mappings needed to enter long mode,
the active CR3, and the immediate CR3 reload after successful publication.
The owner handles the remaining fixed user mappings. This is still one BSP,
one fixed process and one explicitly owned address space; whole-Linux
acceptance remains **HOLD**.

## Root and request contract

The three external roots must be resident, stable and mutually disjoint. Their
exact sizes are 320, 24,576 and 32 bytes respectively. All request and receipt
words use little-endian `u64` encoding.

| Request offset | Meaning |
| --- | --- |
| 0 | Version, exactly 3 |
| 8 | Kernel image start, exactly `0x100000` |
| 16 | Page-aligned exclusive kernel image end, at most `0x3ff000` |
| 24 | Physical address of the six-page table slab |
| 32 | Reserved former code-backing slot, exactly zero |
| 40 | Reserved former data-backing slot, exactly zero |
| 48 | Reserved former stack-backing slot, exactly zero |
| 56 | Physical address of the two-page user copy backing |
| 64 | Actual adjacent 256-byte `HKUSR001` claim receipt |

The fixed table and copy extents must be page aligned, wholly contained in
that nonempty image interval, nonwrapping and mutually disjoint. Six physical
page addresses come only from request offsets 192 through 232, in stack, code
and data0..3 order. Each names an aligned page wholly inside
`[0xc01000, 0x4000000)`. All fifteen page pairs must be distinct; the separated
image and allocator windows also exclude overlap with either fixed extent.

The owner validates all 32 claim words: magic/version, six-page count, page
size, fixed user VAs and loader alias, used metadata and arena-count bounds,
all six arena indices below that count, the free-before bound and exact
six-page decrement, alignment/purpose, fixed pool and zero reserved words.
The original claim owner separately binds each selected arena and occupied
bit to actual allocator metadata. Paging consumes that real published receipt;
the caller does not construct a synthetic claim or populate a reserved header slot.

The runtime composite root is a fixed 64-byte header followed immediately by
the 12,288-byte claim work. Paging borrows only its first 320 bytes. The claim
owner receives the subview beginning at offset 64; stack and ELF initialization
later use the pages selected by that same receipt. All 64 header bytes remain
unchanged. The caller binds static values to actual linked roots and all six
dynamic values to successfully held allocations. The owner
cannot authenticate physical provenance from a borrowed byte-buffer address.
The build's physical-root bindings and the guest's page-table reconstruction
cover that separate obligation.

The table root contains, in order, PML4, PDPT, kernel PD, copy PT, user PD and
user PT. Each page contains 512 eight-byte entries. The receipt must initially
contain 32 zero bytes.

## Complete bootstrap-state admission

Before writing either mutable root, HIA examines every one of the 3,072 table
entries. It accepts only this initial structure:

| Table entries | Required initial content |
| --- | --- |
| PML4[0] | PDPT physical address, flags `0x7` |
| PML4[256] | The same PDPT physical address, flags `0x3` |
| PDPT[0] | Kernel PD physical address, flags `0x7` |
| Kernel PD[0..511] | Supervisor writable 2 MiB identity leaves, flags `0x83` |
| Every remaining entry | Exactly zero |

The hardware accessed bit may already be set on the three present nonleaf
entries. Accessed and dirty bits may already be set on a present huge leaf.
Those are the only admitted variations. An absent entry containing accessed
or dirty bits is refused; a dirty bit on a nonleaf entry is refused. Different
addresses, extra user mappings, altered permissions, reserved bits and a
previously published table all fail admission.

Shape, request geometry, receipt state and the complete table inspection all
finish before any publication. Ordinary refusals preserve every byte of the
request, tables and receipt, including their surrounding guards in the host
campaign.

## Published mappings

HIA initializes the six user-program leaves, the existing three copy-table
leaves and five supervisor loader leaves, then connects the user PD and PDPT. It replaces the existing supervisor huge
leaf at kernel PD[3] with the copy PT pointer last. The exact changed words are
recorded by flattened index in
`compatibility/disk-init-user-paging-abi.json`.

| Virtual extent | Physical backing | User permission |
| --- | --- | --- |
| `0x40000000..0x40001000` | Claimed PMM code page | Read and execute |
| `0x40002000..0x40003000` | Claimed PMM stack page | Read/write, non-executable |
| `0x40004000..0x40008000` | Four independently claimed PMM pages | Read/write, non-executable |
| `0x600000..0x602000` | Two resident copy pages | Read/write, non-executable |
| `0x610000..0x615000` | Claimed code and data0..3 pages | Supervisor read/write, non-executable |
| `0x7ff000..0x800000` | Identity-mapped snapshot guard | Supervisor read/write, non-executable |

The code gap at `0x40001000` and stack guard at `0x40003000` stay unmapped.
All other copy-PT and user-PT entries remain absent. Identity mappings and
supervisor high aliases outside the changed subtrees remain unchanged. The
shared PDPT and kernel PD mean the modified subtrees also change their
corresponding supervisor high aliases. Existing hardware bits on unmodified
entries are preserved exactly. The old kernel PD[3] is deliberately
replaced, including its old huge-leaf accessed/dirty bits, by a fresh pointer.
There are seventeen changed eight-byte words in total. The five loader leaves
occupy copy-PT indices 16 through 20; adjacent loader pages remain unmapped.
This describes the initial paging publication. After successful native ELF
fills, the current default's [retirement owner](native-disk-init-loader-alias-retire.md)
validates all 3,072 post-paging entries and clears only those five leaves,
including their shared high-half aliases. Its local CR3 reload completes
before stack initialization. The original seventeen-entry paging receipt,
all six user mappings and all six frame owners remain unchanged; supervisor
identity aliases remain as well. Initial-publication host controls keep the
pre-retirement topology, while default guest observers explicitly select the
later retired topology.

The final receipt is `[1, tables_physical, 17, 1]`. Its last word directs the
caller to reload CR3 before using the changed mappings. The version word is
written after the other receipt fields. Reusing the nonempty receipt returns
status 4; clearing only the receipt still leaves a nonbootstrap table and
returns status 3.

Publication is restricted to a boot boundary with exclusive BSP ownership,
interrupts disabled and no user execution. `paging_write` stores each entry
byte by byte. From the first store until successful return and the completion
of the mandatory CR3 reload, nobody may access the affected virtual aliases:
`[0x600000, 0x800000)` and `[0x40000000, 0x40200000)`. Because the operation also
publishes PDPT[1], this exclusion covers its entire parent-pointer span
`[0x40000000, 0x80000000)` while the pointer is incomplete. The shared tables
require the same exclusion for the supervisor high aliases
`[0xffff800000600000, 0xffff800000800000)` and
`[0xffff800040000000, 0xffff800080000000)`.

Active kernel code, kernel stack, tables, request and receipt use unaffected
identity mappings below `0x400000` throughout publication. The actual runtime's
image ends before `0x3ff000`; its linked root bindings establish this geometry.
The access exclusion also applies to interrupt, NMI and exception handlers,
and to any device actor using these virtual translations. Having one BSP and
clearing IF alone does not establish that exclusion or make bytewise stores
atomic.

All six allocated frames remain reachable through the unchanged supervisor
identity mapping of the PMM window. Paging writes no bytes into those frames.
Their contents remain opaque until the unchanged native stack or ELF page
owner initializes them. The ELF owner uses the five contiguous supervisor
RW+NX loader aliases over potentially noncontiguous physical pages. All six
claims remain held for the boot.

This is bounded boot publication, not an atomic update of live mappings. The
owner performs no TLB invalidation, SMP shootdown, allocation, reclaim,
demand paging or general address-space transition. The architecture caller
retains the immediate CR3 reload before admitting any use of the new aliases.

## Results and verification

| Return status | Meaning |
| --- | --- |
| 0 | All seventeen entries and the receipt were published |
| 1 | A root has the wrong length |
| 2 | Request version, reserved slot, claim, image interval or physical extents are invalid |
| 3 | The complete table root does not match the bootstrap state |
| 4 | The receipt is not empty |

The native host suite can execute the owner from the actual admitted runtime
graph:

```sh
python3 -B tests/test_disk_init_user_paging.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-user-paging-host
```

For development before graph integration, use `--compiler-dir
.toolchain/link-views-compiler` instead of `--runtime-report`. That mode validates
the locked compiler, compiles the exact source twice, links a separate shared
object and identifies the complete loaded native text. Its report explicitly
does not claim runtime-graph or guest execution.

The current version-3 campaign executes 3,586 native calls from the actual
runtime graph: 98 publications and 3,488 refusals. It compares 89,391,808
complete root bytes plus guards, controls all 3,072 table slots and all 32
claim words, and exercises all fifteen duplicate-page pairs. Independent
page walks check six noncontiguous user backings and five supervisor RW+NX
loader aliases. Only seventeen entry words are published. Shared observer
controls accept two valid states and reject 189 altered states. Source, tool,
loaded-text and runtime bindings are reread after execution. Separate
[integrated guest evidence](native-disk-init-user-memory-claim.md#executed-evidence)
observes actual allocations, CR3, page tables and complete initialized frames.

### Historical version-2 qualification

The earlier single-stack version-2 suite retains complete table-slot and hardware-bit
coverage and adds all sixteen claim words, the reserved static stack slot,
unpublished claims and physical window boundaries. The shared observer
receives the independently predicted physical page and exact receipt as
explicit arguments; it never substitutes a dynamic value into linked symbols.
The suite executes 3,470 native calls from the actual 57-object runtime graph:
96 publications and 3,374 refusals. It compares 86,056,000 complete root bytes
plus allocation guards, controls every one of the 3,072 initial table slots
and all sixteen claim words, and verifies that only twelve entry words are
published. Shared observer controls accept two valid states and reject 145
altered states. Complete native text and every source and tool are reread
after execution. These historical host calls establish no physical provenance or TLB
effect; their separate [single-stack guest evidence](native-disk-init-stack-claim.md#executed-evidence)
observes the real allocation, page tables, CR3 and stack contents in the
corresponding historical 57-object image.

### Historical version-1 qualification

The earlier version-1 suite performed 3,422 native calls: 96 successful publications and 3,326
refusals. It covers nineteen physical layouts, independent hardware-bit
patterns, every table slot, root-shape failures, physical wrap/range/alignment,
all pairs of overlapping extents, all receipt bytes, permission and reserved-bit
changes, and both replay boundaries. It compares 84,427,584 complete root bytes
plus allocation guards, and separately walks the resulting x86 tables to
check virtual translations and effective permissions. Every call retains its
original and returned root bytes in the compressed execution trace.

This host result proves no hardware TLB effect or guest execution. The runtime
campaign independently binds the linked object, observes the actual CR3 and
all 3,072 guest entries, and follows the user program through native syscalls.

That historical integrated campaign passed the same 3,422 calls from the actual six-object
boot graph. Its separate observer controls accept two valid table states and
reject 113 altered states, including nonleaf dirty bits, absent-entry A/D,
request/receipt mutations and wrong CR3. Eighteen PC/Q35 boots pass: twelve
runtime cases and six process cases. Sixteen admitted boots publish exactly
one receipt and eight user-page mappings. Both real memory refusals leave the
user tables and receipt empty, retaining the supervisor identity copy mapping.
All boots observe CR3 at the actual table allocation and retain actual hardware
A/D indices with the complete guest dumps.

The final executable binding also checks the six argument registers and exact
lengths, the readonly physical-address request, the result store and refusal
branch, and both CR3 instructions in the ELF64 and Multiboot ELF32 images.
The full image SHA-256 is
`cf88e45884e3f67c332cdc5f9881e4e72dcd934ce1e759a9aa807740fd5f536f`.
The [complete capsule](../validation/native-disk-init-user-paging-20261211/README.md)
records this checkpoint separately from the development host graph.
