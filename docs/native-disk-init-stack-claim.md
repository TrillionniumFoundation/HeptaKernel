# Historical native allocation of one user-stack page

The historical single-stack runtime at commit
`851d6ae93f8ba47addbaf0ab9ef16ae9a4d3f6da` claimed one physical page from its
initialized PMM and used that page as the backing for the fixed user stack. Native HIA
owns the allocator transition, the claim receipt, page-table admission and
complete stack-page initialization. The user virtual page remains
`0x40002000`, with initial RSP `0x40002f40`.

This is one allocation held for the entire boot. It does not add release,
process reclamation, demand paging, multiple address spaces or concurrent
allocation. The system remains one BSP and one fixed process; full Linux
acceptance remains **HOLD**.

The current default uses the separate [six-page user-memory claim](native-disk-init-user-memory-claim.md).
The contract, image and executed evidence below describe the earlier
single-page consumer; reproduction commands require that historical checkout.

## Owner, roots and lifetime

`src/disk_init_stack_claim.hepta` exports
`native_disk_init_stack_claim(pool:readbuf, metadata:mutbuf, work:mutbuf) -> u64`.
Its source-bound contract is
[`compatibility/disk-init-stack-claim-abi.json`](../compatibility/disk-init-stack-claim-abi.json).
It uses the existing disjoint-view compiler and imports only the unchanged
`native_disk_init_pmm_pages` allocator provider. The three actual roots are
resident, stable and pairwise disjoint:

| Root | Exact bytes | Meaning |
| --- | ---: | --- |
| `pmm_work`, read-only | 12,288 | Original successful PMM initialization receipt, packets and pristine staged metadata |
| `pmm_metadata`, mutable | 4,096 | Official allocator metadata capacity |
| `stack_claim_work`, mutable | 8,192 | Claim receipt, private allocator request/reply and metadata staging |

The caller must have successfully initialized this exact allocator and must
retain exclusive ownership throughout the claim. The original initialization
work remains immutable. A consistent receipt does not authenticate physical
provenance; the actual successful call, bounded firmware discovery, source
binding and root-address binding supply that separate evidence.

The claim receipt must initially be all zero. Official metadata must match
the pristine state retained by initialization, including its unused capacity
tail. This is the allocator's first consumer. Reusing a published claim or
passing metadata already changed by another consumer is refused.

The page remains occupied after any later startup failure, process exit or
permanent halt. No runtime path releases it or resets the allocator. Kernel
stacks, page tables, metadata, driver resources and other resident roots
retain their existing owners.

## Staging and publication

The owner validates the original PMM receipt, exact metadata extent and
pristine metadata before copying the used prefix into private staging. An
initial count query must match the original PMM receipt. The owner then
invokes the unchanged allocator with alignment one page. The native
provider selects a free page from the admitted arenas and records its
occupancy in that staged state. Module exclusions remain absent from the
arenas and cannot become allocation candidates.

The selected address must be page aligned and wholly inside
`[0xc01000, 0x4000000)`. The returned arena index is bound to the initialized
arena set. A subsequent count query must report exactly one fewer free page.
Only reconciled staged metadata is copied back to the official root. The
owner then writes its claim fields and publishes the `HKSTK001` magic last.

All refusals preserve official metadata and the complete 128-byte receipt.
Provider refusals may alter declared private scratch. The original PMM work,
metadata capacity tail, work gaps and unused work tail are preserved. This
bytewise publication requires exclusive ownership and is not a concurrent
or multiword atomic transaction.

The claim operation never reads or writes physical-frame contents. Allocation
changes metadata ownership; the existing native stack initializer later
initializes the page.

| Work offset | Capacity bytes | Region |
| --- | ---: | --- |
| 0 | 128 | Published claim receipt |
| 128 | 32 | Allocator request |
| 160 | 24 | Allocator reply |
| 184 | 8 | Untouched gap |
| 192 | 4,096 | Private metadata staging; only the exact used prefix is written |
| 4288 | 3,904 | Untouched tail |

After success, the final request is `(2, 0, 0, 0)` and its reply is
`(0, free_after, UINT64_MAX)`. The staged metadata matches the new official
used prefix. The `HKPMM001` receipt remains an initialization record: its
initial free count is not overwritten by a later consumer.

## Claim receipt

The receipt consists of sixteen little-endian `u64` words:

| Offset | Field | Required meaning |
| --- | --- | --- |
| 0 | Magic | `HKSTK001`, published last |
| 8 | Version | 1 |
| 16 | Physical page | Allocated page inside the bounded PMM window |
| 24 | Page bytes | 4,096 |
| 32 | User virtual address | `0x40002000` |
| 40 | Used metadata bytes | Exact initialized extent, between 105 and 4,096 |
| 48 | Arena index | Actual allocation arena; less than the initialized arena count and 32 |
| 56 | Free before | Initial free-page count, between 1 and 13,311 |
| 64 | Free after | `free_before - 1` |
| 72 | Alignment in pages | 1 |
| 80 | Purpose | 1, the default user stack |
| 88 | Pool start | `0xc01000` |
| 96 | Pool end | `0x4000000` |
| 104, 112, 120 | Reserved | Zero |

The full-width result is 0 on success. Invalid shape or initialization records
return `-22`; a nonempty claim or changed official metadata returns `-16`.
Allocator exhaustion returns `-12`; unexpected provider results or failed
reconciliation return `-5`. Errors use full-width two's-complement encoding.

## Same receipt used by paging and stack initialization

The runtime reserves one 8,256-byte composite data root. Its first 64 bytes
are a fixed paging header; the following 8,192 bytes are the actual claim
work. The final-image binder checks these exact relationships:

| Consumer | Pointer | Exact length |
| --- | --- | ---: |
| Claim owner work | `stack_claim_work == paging_request + 64` | 8,192 |
| Paging owner request | `paging_request` | 192 |
| Native stack initializer page | Physical word at `stack_claim_work + 16` | 4,096 |

The header contains `(2, kernel_start, kernel_end, pml4, user_page,
user_data, 0, user_first)`. Offset 48 is reserved zero. Its eight words remain
unchanged; the architecture caller does not construct a dynamic request or
copy a synthetic claim. The paging read view includes the actual adjacent
128-byte claim receipt and excludes its private scratch.

The [paging v2 owner](native-disk-init-user-paging.md) validates every claim
word, the fixed virtual purpose, alignment, bounded pool and count relation.
It reads the stack physical address only from request offset 80. Fixed code,
data, copy and table backings remain disjoint inside the linked image. The
stack page lies above all fixed resources and outside their owners.

Boot order is memory admission, PMM initialization, stack claim, paging
publication, native CR3 reload, device/ELF startup, native complete-page stack
initialization, context publication and user entry. Each transition checks
the preceding native result. `stack_claim_state` separately records the one
call and its full-width status. The image binder checks the actual arguments,
call targets, guards and physical-address load in both executable encodings.

The bootstrap supervisor identity map covers the bounded PMM window. The
allocated frame is therefore accessible to the native initializer without
changing the existing identity leaves. Active kernel code, kernel stacks,
tables and records continue using unaffected mappings below 4 MiB during
the bytewise paging publication. No user or device actor may use affected
aliases before the native CR3 reload completes.

The unchanged [native stack owner](native-disk-init-start-stack.md) clears all
4,096 bytes and writes the argument/auxiliary-vector tail after its own
admission. Physical contents are opaque before that operation. A startup
refusal before stack initialization does not justify a zero-page assertion,
even when a particular emulator happens to return zeroed RAM.

## Build composition

The PMM graph adds this owner to the initialization coordinator and two
unchanged provider bodies. It contains four objects, seven ABI records and
three external rel32 call sites under the existing gate24. There are no
imports into the other ordinary graphs. The production composition is
**57 native objects**: graphs of 32, eight and four objects, plus thirteen
separately bound privileged objects. The image has 23 external native call
sites and retains the same eight compiler profiles.

The earlier [56-object PMM receipt](../validation/native-disk-init-pmm-20261212.json)
is historical evidence for metadata initialization with zero guest
allocations. Its image hashes and test counts do not qualify this different
claim-backed image. The earlier 53-object timer and other checkpoints remain
bound to their own images as well.

## Independent observations and reproduction

`tests/test_disk_init_stack_claim_reference.py` derives the allocator
transition from the independent PMM model. It predicts the selected physical
page, every metadata byte, all work bytes and the complete receipt. The
native host campaign uses ordinary owned buffers and checks accepted and
refused calls against that reference. Host buffer tests do not establish
physical loader provenance or guest execution.

Guest observations parse actual Multiboot rows and module records, construct
the independent initial allocator state, and predict its first allocation.
QMP dumps that predicted physical page separately from the kernel image.
The observer compares the complete claim root and metadata transition,
unchanged original PMM work, static paging header, receipt and all page-table
entries. It never inserts a runtime physical address into the linked symbol
table or treats the returned address as the expected answer.

After successful stack initialization, the full physical page is compared
with the independent initial-stack model and known normal user stack writes.
Before initialization its retained bytes remain opaque. Additional frozen
CPL3 snapshots can compare the held allocation and stack across continued
PIT service while retaining the separate last SYSCALL-frame checks.
Corrupt-evidence controls modify saved host copies only; no guest memory is
altered to produce a result.

Build the selected runtime with its eight qualified compiler roots first.
Then use fresh output directories:

```sh
python3 -B tests/test_disk_init_stack_claim_reference.py
python3 -B tests/test_disk_init_stack_claim.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-stack-claim-host
python3 -B tests/test_disk_init_user_paging.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-user-paging-host
python3 -B tests/test_disk_init_pmm_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-pmm-runtime
```

The ordinary, process, stop-path, CR3-refusal and timer campaigns retain their
separate purposes and must be run against this exact integrated image.
The build report alone has status `BUILT` and does not qualify execution.

## Executed evidence

The [2026-12-12 stack-claim receipt](../validation/native-disk-init-stack-claim-20261212.json)
records the 57-object runtime with ELF32 SHA-256
`c8b8030b0818f208c29a8b5ed58589f966ca2b2ffd431989d825e71d9f0cd09e`.
It binds all 179 runtime sources, eight compiler profiles, the native call
sites and both executable encodings. Of the earlier 56 objects, 55 are
byte-identical; paging v2 is the changed owner and the stack claim is new.

The host campaign initializes 74 native pools and performs 272 native claim
calls: 74 accepted calls and 198 refusals. It also performs 86 allocator
lifetime calls while retaining the claimed page. Independent models compare
11,154,224 complete root bytes; every tested refusal preserves the complete
metadata, receipt and private work. A separate trace audit independently
recomputes these call and byte counts. The six reference unit tests pass.
These ordinary host buffers do not establish physical-frame provenance and
the claim owner never accesses physical-frame contents.

The paging suite executes the owner from the actual runtime graph in 3,470
calls: 96 publications and 3,374 refusals. It compares 86,056,000 complete
root bytes plus allocation guards, controls all 3,072 table slots and all
sixteen claim words, and verifies the twelve published entry words. Shared
observer controls accept two valid states and reject 145 altered states.

| Actual guest campaign | Executions | Observed result |
| --- | ---: | --- |
| PMM and allocated stack | 10 | Eight successful initializations and stack allocations; two early memory refusals; 616 syscall/return pairs; 2,998 actual CPL3 IRQs and 71 additional idle IRQs |
| Ordinary runtime | 12 | 308 syscall/return pairs; two native layout refusals; held allocations retained after later startup failures |
| Process termination | 6 | 150 syscalls and 144 completed returns; 54 `fstat` calls with 4,320 complete stat bytes compared; held allocations retained after exit |
| Stop paths | 4 | Four delivered exceptions and native stop-report calls; 264 exact diagnostic bytes; held initialized stacks retained |
| CR3 refusal caller fixtures | 4 | Four native refusals before device initialization, retaining all 57 native objects; these are explicitly test-only caller variants |

Together the campaigns contain 36 guest executions, 1,074 actual syscalls and
1,068 completed returns. The PMM campaign covers PC and Q35 at 8, 16, 32, 64
and 96 MiB. Its eight successful boots allocate one stack page each and free
zero pages. Four real loader modules are preserved; their actual extents
are below the allocator window. Host cases separately cover exclusions inside
that window. The guest observer rejects 220 corrupt saved-evidence variants,
without modifying live guest memory. It compares the full independently
predicted physical stack page after initialization and retains opaque bytes
on earlier failure paths. Resumed snapshots preserve the occupied-page
metadata and unchanged original PMM work through continuing timer service.

The default Make upgrade preserves all 1,980 files in the prior revision,
binds the same 179 sources, and produces ELF32 and ELF64 images byte-identical
to the direct runtime build. A repeat cache check selects the same revision,
preserves the complete reports and images, creates no revision and boots no
QEMU guest. Cache verification does not supply additional execution evidence.

All campaigns retain their original source, tool, native-text and image
identities. Historical 56-object and 53-object counts remain attached to
their original receipts. The present result qualifies one exclusive,
boot-lifetime stack allocation; reclamation, general virtual memory,
concurrent allocation and full Linux acceptance remain **HOLD**.
