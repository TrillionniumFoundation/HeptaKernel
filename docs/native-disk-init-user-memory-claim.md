# Native PMM ownership of the initial user pages

The default disk-init runtime allocates six independent physical pages from
its native PMM: one stack page, one code page and four data pages. Native HIA
owns each allocator transition, the shared claim receipt, page-table policy
and complete frame initialization. The fixed user virtual layout is retained;
physical contiguity is neither required nor assumed. The linked image no
longer contains static `user_stack`, `user_page` or `user_data` backings.

This is one exclusive, first-consumer allocation transaction held for the
entire boot. It does not implement release, process reclamation, demand
paging, scheduling or concurrent allocation. One BSP and one fixed process
remain the execution scope. Full Linux acceptance remains **HOLD**.

The earlier [single-stack claim](native-disk-init-stack-claim.md) and its
57-object receipt are historical evidence for a different image. The current
six-page owner replaces that consumer in the default graph; the earlier
source and component contract remain available separately.

## Owner and three resident roots

`src/disk_init_user_memory_claim.hepta` exports
`native_disk_init_user_memory_claim(pool:readbuf, metadata:mutbuf, work:mutbuf) -> u64`.
Its [source-bound ABI](../compatibility/disk-init-user-memory-claim-abi.json)
uses the existing disjoint-view compiler and imports only the unchanged
`native_disk_init_pmm_pages` allocator provider.

| Root | Exact bytes | Ownership |
| --- | ---: | --- |
| Original `pmm_work`, read-only | 12,288 | Successful initialization receipt, packets and pristine staged metadata; unchanged throughout the boot |
| Official `pmm_metadata`, mutable | 4,096 | Allocator metadata capacity; used prefix published only after all six allocations reconcile |
| `user_memory_work`, mutable | 12,288 | Public receipt, allocator request/reply, current and previous metadata stages, staged receipt and untouched gaps |

The caller supplies stable, mapped, pairwise-disjoint roots and exclusive
ownership. The original PMM receipt must describe a successful admitted pool.
Official metadata must equal the pristine initialization prefix and zero
capacity tail. The public 256-byte claim receipt must initially be all zero.
A prior published claim or metadata changed by another consumer is refused.
Numerical receipt consistency does not establish physical provenance; the
real successful call, firmware admission and final-image root binding supply
that separate evidence.

An admitted pool with fewer than six free pages returns `-12` before any
private scratch is written. Other result values are full-width `u64`
encodings of `0`, `-22` for shape or pool-record refusal, `-16` for busy or
stale public state, and `-5` for an unexpected provider result or transition.

## Six staged transitions and publication

The owner copies only the used metadata prefix into private current staging
and queries its free count. That result must match the original PMM receipt.
It then performs six one-page allocations with alignment one page. Before
each allocation it snapshots the current used prefix into the previous-state
region. The unchanged allocator chooses the next page from its admitted
arenas. Each successful reply must name one aligned page in
`[0xc01000, 0x4000000)` and an actual arena containing that page.

Each transition permits exactly one previously clear occupied bitmap bit and
one decrement of the selected arena's free-count word. Every other used
metadata byte must match the immediately preceding snapshot. All six returned
pages must be distinct. The final read-only count query must equal the
initial free count minus six. Retained module exclusions remain absent from
the arena set and cannot become allocation candidates.

Only after all checks does the owner copy the current used prefix into the
official metadata, publish the receipt fields and write the `HKUSR001` magic
last. All refusals preserve official metadata and the public receipt.
Provider refusals may alter declared private scratch. Root-shape, busy-state
and insufficient-capacity refusals preserve the entire work root. Publication
uses ordinary byte stores under exclusive ownership; it is not a concurrent
or multiword atomic transaction.

| Work offset | Capacity bytes | Region after success |
| --- | ---: | --- |
| 0 | 256 | Public claim receipt |
| 256 | 32 | Final count request `(2, 0, 0, 0)` |
| 288 | 24 | Final reply `(0, free_after, UINT64_MAX)` |
| 312 | 8 | Untouched gap |
| 320 | 4,096 | Used metadata prefix after all six allocations; unused capacity preserved |
| 4416 | 4,096 | Used metadata prefix after the first five allocations; unused capacity preserved |
| 8512 | 256 | Complete staged receipt matching the public receipt |
| 8768 | 3,520 | Untouched tail |

The initial `HKPMM001` receipt remains an initialization record with its
original free count. No consumer overwrites that record. The claim owner
never reads or writes physical-frame contents.

## Shared 256-byte receipt

Every word is a little-endian `u64`. Page and arena arrays have the same order:
stack, code, data0, data1, data2 and data3.

| Receipt offset | Meaning |
| --- | --- |
| 0 / 8 | Magic `HKUSR001` / version 1 |
| 16 / 24 | Page count 6 / page size 4,096 |
| 32 / 40 | Used metadata bytes / actual arena count |
| 48 / 56 | Initial free pages / initial free pages minus six |
| 64 / 72 | Alignment one page / initial-user-memory purpose 2 |
| 80 / 88 | Pool bounds `0xc01000` / `0x4000000` |
| 96 / 104 / 112 | Stack VA `0x40002000` / code VA `0x40000000` / data VA `0x40004000` |
| 120 | Supervisor loader alias base `0x610000` |
| 128..168 | Six independently allocated physical page addresses |
| 176..216 | Six corresponding arena indices |
| 224..248 | Four reserved zero words |

The static paging header is 64 bytes followed immediately by the actual
12,288-byte claim work, forming one 12,352-byte resident allocation. The claim
owner receives the subview at header offset 64. Paging v3 reads the first
320 bytes: the unchanged static header and the original published receipt.
Header words 32, 40 and 48 are reserved zero. Assembly neither constructs a
replacement receipt nor inserts dynamic physical addresses into the header.

Paging validates all 32 receipt words, all six arena bounds, all six physical
page extents and all fifteen distinct-page pairs. Its separate 32-byte
publication receipt remains version 1 and records 17 published entry words.
All 3,072 bootstrap entries and their precise hardware A/D allowances are
validated before any table or receipt store.

## Mappings, initialization and lifetime

| Virtual extent | Physical owner | Effective permission |
| --- | --- | --- |
| `0x40000000..0x40001000` | Claimed code page | User read/execute |
| `0x40002000..0x40003000` | Claimed stack page | User read/write, NX |
| `0x40004000..0x40008000` | Four independently claimed data pages | User read/write, NX |
| `0x610000..0x615000` | Code and data0..3, in that order | Supervisor read/write, NX |
| `0x600000..0x602000` | Existing two resident copy pages | User read/write, NX |

The five loader aliases occupy copy-PT indices 16 through 20. The surrounding
loader pages and existing code/stack user guards remain absent. The table
owner performs no frame initialization and no TLB invalidation; the caller
completes the existing guarded CR3 reload before using any new alias.
After all five ELF fills, the current runtime invokes the separate
[native retirement owner](native-disk-init-loader-alias-retire.md). It clears
those five leaves and their shared high-half aliases, reloads CR3 and publishes
its receipt before stack initialization. The six allocations and user mappings
remain; supervisor physical identity aliases are also retained. This closes
the temporary loader lifetime without qualifying global W^X or physical frees.

The unchanged native stack owner receives the first physical page and
initializes all 4,096 bytes. The unchanged native ELF page owner initializes
code and four data pages through the contiguous supervisor aliases. Their
underlying physical pages may be noncontiguous. Initial user RSP remains
`0x40002f40`; `/bin/init`, the argument block and the fixed ELF policy are
unchanged. Kernel stacks, page tables, metadata and driver roots retain their
separate resident owners.

Allocated frame contents remain opaque until their corresponding native
initializer succeeds. Earlier startup refusals do not imply zero contents.
All six allocations remain occupied after later paging/device/loader failure,
process exit or permanent halt. There is no runtime free or allocator reset.

## Build and independent observations

The four-object PMM graph contains the initialization coordinator, unchanged
multi-arena initializer and allocator, and the new six-page consumer.
Its existing gate24 admits seven ABI records and three external relocations.
The current runtime has 58 native objects in graphs of 32, eight and
four objects plus fourteen separately bound privileged objects, with eight
locked compiler profiles and 24 external native calls. The additional
retirement owner preserves the prior 57 native objects byte for byte. It does not claim a
general mixed-profile gate.

The independent reference derives the initial allocator from actual firmware
and module intervals, selects each page using a set allocator and separately
checks the exact six bitmap/count transitions. Guest observations use that
prediction for six separate physical dumps and for cross-page user-data
polling. Addresses returned by the native allocator are never used as the
expected physical ownership, and the linked symbol table is not modified.
Complete original PMM work,
official metadata, both private stages, receipt, page tables and post-init
frame contents are compared. Early frame bytes are retained as opaque data.
Saved-evidence controls alter host copies only.

Build the selected runtime with its eight qualified compiler roots, then use
fresh output directories:

```sh
python3 -B tests/test_disk_init_user_memory_claim_reference.py
python3 -B tests/test_disk_init_user_memory_claim.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-user-memory-host
python3 -B tests/test_disk_init_user_paging.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-user-paging-host
python3 -B tests/test_disk_init_pmm_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-user-memory-runtime
```

## Executed evidence

The historical [2026-12-12 user-memory receipt](../validation/native-disk-init-user-memory-20261212.json)
records the 1,533,780-byte ELF32 image with SHA-256
`ae2b39ec3a6a00b05d202cf8a35aedac2fae2fa7ab400fba00cfafddd8880dbb`.
Its linked kernel extent ends at `0x352000`. The source, caller, complete native
text and both executable load images are bound by the runtime build report.
The host counts and 36-boot matrix below belong to that 57-object checkpoint.
The current [58-object retirement evidence](native-disk-init-loader-alias-retire.md#executed-evidence)
has its own image and 40-boot campaign: 216 retained allocations, zero frees,
24 successful retirement calls and four documented caller refusals. It does
not add the historical host or guest totals to its own native execution count.

The actual-runtime native claim campaign passes 82 pool initializations and
281 claim calls: 73 accepted calls and 208 refusals, including nine ordinary
insufficient-capacity refusals. It also performs 86 allocator lifetime calls
while retaining all six claimed pages. Independent expectations compare
13,128,496 complete root bytes. Explicit six one-page arenas and mixed
one/two/three-page arenas exercise noncontiguous physical ownership and each
previous-state snapshot. No physical-frame bytes are accessed on the host.

The actual-runtime paging campaign passes 3,586 calls: 98 publications and
3,488 refusals, comparing 89,391,808 complete root bytes plus guards. It covers
all 3,072 table slots, all 32 claim words, all fifteen duplicate-page pairs,
noncontiguous physical layouts and the five supervisor RW+NX loader aliases.
Only seventeen entry words change. Shared observer controls accept two valid
states and reject 189 altered states. Loaded native text, source inputs,
compiler identities and the runtime report are reread after execution.

| Actual guest campaign | Executions | Observed result |
| --- | ---: | --- |
| PMM and six user pages | 10 | Eight successful initializations, 48 page allocations and zero frees; two early memory refusals; 616 syscall/return pairs; 3,072 CPL3 IRQs and 76 additional idle IRQs |
| Ordinary runtime | 12 | Four successful programs, 308 syscall/return pairs and two native layout refusals; claims held after later startup failures |
| Process termination | 6 | 150 syscalls and 144 returns; 54 `fstat` calls and 4,320 stat bytes compared; held allocations retained after exit |
| Stop paths | 4 | Four delivered exceptions and native reports, with 264 exact diagnostic bytes; initialized frames and held claims retained |
| CR3 refusal caller fixtures | 4 | Native refusal before device initialization, retaining all 57 native objects; explicitly test-only caller variants |

Together these campaigns contain 36 guest executions, 1,074 syscalls and
1,068 completed returns. Thirty-two boots reach the claim owner and allocate
192 pages in total; zero pages are freed. Twenty-two executions reach frame
initialization, with 540,672 complete frame bytes compared at their first
frozen snapshots. Earlier refusal paths retain opaque frame contents. The PMM matrix covers PC and Q35 at
8, 16, 32, 64 and 96 MiB. Four actual loader modules are preserved, all below
the allocator window; host cases independently exercise exclusions inside
that window. The observer rejects 396 corrupt saved-evidence variants without
modifying live guest memory. Resumed user snapshots retain all six claims and
complete initialized frame contents through continuing native timer service.

The default Make upgrade preserves 2,059 prior-revision files, binds the same
179 runtime sources and produces ELF32 and ELF64 images byte-identical to
the direct build. Repeat cache verification creates no new revision or QEMU
boot. Cache evidence does not add guest executions.

Historical single-stack, metadata-only PMM and timer receipts remain attached
to their original images. This result qualifies the bounded initial six-page
consumer. General memory ownership, release, SMP, scheduling and full Linux
acceptance remain **HOLD**.
