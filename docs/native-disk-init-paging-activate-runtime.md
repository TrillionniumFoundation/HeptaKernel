# Native HIA CR3 and PIC activation in the disk runtime

The fixed single-BSP disk runtime calls the original
`native_disk_init_paging_activate` HIA coordinator after page publication
succeeds. It owns the reload/PIC counters, complete status publications and
provider ordering. The unchanged original CR3 and PIC provider objects remain
present once each. One new caller extends the preserved 95-object prefix to
96 objects, without adding a compiler profile or an ordinary call graph.

## Transition

The entry receives a mutable 32-byte observation, the expected current CR3
root, the candidate root and the physical-address width. These are five
machine words: RDI, RSI, RDX, RCX and R8. The length is checked in its full
64-bit width before any payload access or privileged import.

| Stage | Ordered effect |
|---|---|
| Reload | Increment observation word 0 modulo 2^64, invoke the original CR3 provider with expected root, candidate root and width, publish its complete u64 result at byte 8 |
| Reload refusal | Return that complete result; preserve PIC count and status at bytes 16 and 24 |
| Reload success | Increment the PIC count at byte 16, invoke the original PIC provider, publish and return its complete u64 result at byte 24 |
| Wrong length | Return -22 before reading or writing the observation or invoking either provider |

The coordinator retains the one-BSP, IF-clear, exclusive-root and no-nested-
observer preconditions. Its bytewise observation updates do not promise an
atomic update for concurrent observers.

## Exact startup transport

The existing page-publication guard remains nine bytes and ends exactly at
`paging_cr3_reload_site == paging_activate_arguments_site`. The new argument
sequence is 32 bytes:

- LEA of the original `paging_reload_state` into RDI, then RSI = 32.
- LEA of the original PML4 into both RDX and RCX.
- R8D = 32 physical address bits.

The five-byte CALL targets the original HIA coordinator. Its nine-byte
full-RAX test and refusal branch end at all three success-boundary labels:
`paging_activate_guard_return`, `pic_mask_guard_return` and
`storage_prepare_arguments_site`. The entire transport is 46 bytes. The
previous assembly counter/status stores and the two direct provider calls
are removed. The current assembly inventory is 29 calls.

The original page-publication binding and PIC binding both require this
transport. The pages-alias lifetime binding requires its successful return
before the snapshot, ELF fetch or page materialization. Storage preparation
still begins immediately at the successful PIC boundary.

## Original physical roots

The coordinator borrows a composite view over two existing mutable roots:

| Original root | Composite offset | Length |
|---|---:|---:|
| `paging_reload_state` | 0 | 16 bytes |
| `pic_mask_state` | 16 | 16 bytes |

The composite ends exactly at the original `stop_report_state`. The two
member roots retain their names, lengths, kinds and resident-inventory
entries. No new resident root is declared. One original writable PT_LOAD
with flags 6 must contain all 32 bytes.

Expected and candidate CR3 values intentionally identify the same original,
4096-byte-aligned PML4. Its full original 24,576-byte page-table resident root
must retain its exact extent and permissions. The observation and table root
must be disjoint from each other and from all four original active stacks.
Both scalar values remain below the original 6 MiB bootstrap bound.

## Three strict bootcall owners

The 96-object binder explicitly selects the three-caller metadata inventory:

| Owner | Object index | Section offset | Metadata bytes |
|---|---:|---:|---:|
| Stop | 93 | 0 | 672 |
| Descriptor activation | 94 | 672 | 992 |
| Paging activation | 95 | 1664 | 992 |

The complete section is exactly 2,656 bytes, has the original non-allocated
type/flags/alignment, and admits no unknown suffix. All three original
caller objects and all five unique privileged provider objects are checked
in full, including declared import relocations and original signatures.
The strict 94 single-caller and default 95 two-caller APIs remain unchanged;
an explicit inventory is required for the 96 layout.

## Refusal and compatibility validation

The existing two CR3 refusal variants remain real guest tests on both PC
and Q35. They change only one operand in the new 32-byte argument block:
the expected-root RDX displacement or the R8D width immediate. Every original
native object and every other allocated image byte must remain identical.

Their original oracles remain: statuses 9 and 6, full reload diagnostics,
the complete PIC state still zero, unchanged live CR3, untouched device/DMA/
snapshot resources, the exact stopped runtime record and diagnostic message,
no syscalls and no disk mutation. The changed caller does not acquire normal
runtime qualification.

Existing paging-start, pages-start and storage-preparation copied-image
controls now target the actual HIA coordinator operands and full-width
success boundary. Historical component object counts and control counts
are preserved; the current full-image guest assertions select 96 objects.
The existing boot, fault and syscall stack budgets remain 65,536, 16,384 and
262,144 bytes, with their original three-times capacity rule plus 4,096 bytes.

## Evidence scope

The original three-object component was freshly rebuilt and its unchanged
host test executed on desktop: 1,116 original entries, 38 recompiled controls,
1,154 total native entries and 1,680 controlled imports from the original
cases. The eight-function native graph has a 2,624-byte export stack bound;
the original CR3 and PIC providers contribute 1,360 and 960 bytes. The
assembly call includes an additional eight-byte return address.

These component results are distinct from a complete 96-source runtime build
and guest campaign. The final integration must pass its whole-image binding,
three actual-machine-code stack proofs, all retained runtime targets and
guest observations before those results are claimed.

Full Linux acceptance remains HOLD. This fixed boot-path migration does not
supply Linux scheduling, SMP, complete drivers or all syscall semantics.
