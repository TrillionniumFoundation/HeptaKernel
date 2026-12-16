# Shared-v2 native owned-page transfer

This component consumes the shared planner's 192-byte HKUCP002 plan,
the same 65,600-byte owner envelope and a 4,096-byte staging buffer.
It uses the existing six-word native interface and the existing
hepta.hia.program.kernel-tlb.v1 compiler profile.

The component is inactive. Its build helper compiles, seals, links and inspects
the original object without invoking its entry. Runtime integration must replace
the predecessor transfer object and independently establish the complete caller
stack and actual guest behavior.

## Mapping identity and permissions

The plan binds the global mapping epoch
anonymous_generation + (heap_generation - 1). The transfer validates both
nonzero generations, rejects sum overflow, checks the publication and plan
epochs, and repeats that check after validating every segment and before the
first data store. UINT64_MAX is a readable epoch when its component generations
are representable. The anonymous active-table parity depends only on the
anonymous generation.

The heap state must retain its original minimum and fixed 64-page window.
Its book generation cannot exceed its byte-state epoch, and generation one
requires an empty heap. The rounded current break must agree with the
published heap-page count. A byte-only break change therefore preserves
mapping identity and permits access to the remainder of the final owned page.

Selected initial pages bind their original claim index. Selected anonymous
pages bind their book slot, active table, expected read/write permissions and
NX state. Selected heap pages carry owner kind 2 and bind their heap slot,
physical frame and actual leaf in the original PT0 at slot 8 + heap_slot.
Every selected heap leaf must match physical | NX | PRESENT | WRITE | USER
after removing only the permitted A/D history bits.

Both segments are checked before any data write. Parent pointers, actual CR3
and required supervisor identity mappings are checked using the retained
four-level paging helpers. The terminal does not replace or write page tables,
change CR3, or extend the physical pool.

## Retained implementation

Twelve complete function bodies are retained byte for byte from the original
HIA transfer source: zero-record checking, identity-leaf checking, initial-claim
index resolution, the copy loop, byte read/write helpers, 64-bit loads, and the
original numeric, disjointness, paging-mode and parent-entry checks.

The original aligned 32-bit read-modify-write primitive preserves surrounding
byte values within the same owned page. The selected transfer range and staging
buffer remain bounded by the admitted plan. A zero prefix performs no user-data
or staging-data access.

The new functions validate the v2 plan, context, global epoch and selected
heap segment. The author regenerates the predecessor source and ABI before
retaining its function bodies, and binds the exact shared planner and context
contract. Python authors HIA text and validation metadata; the pinned HIA
compiler emits the machine code.

## Caller contract

The caller must first complete shared-v2 planner admission over the same stable
owner snapshot and exact plan. Full PMM ownership is established there; the
transfer repeats selected geometry, generation, claim/book and actual hardware
mapping checks. It does not independently rerun the complete PMM ownership graph.

The current execution contract is an exclusive single BSP with IF and DF clear,
no concurrent owner or mapping changes, no nested entry, no NMI work, stable
resident kernel roots and no live kernel red zone. Numeric pointers must denote
the build-bound identity-mapped kernel buffers. The component supplies no
page-fault recovery or SMP synchronization.

Successful compilation and static text/stack binding establish compilation
properties only. They do not qualify physical transfer, the privileged consumer,
syscall 12, a live runtime route or full Linux acceptance. The exact candidate
has zero subject entries in its standalone build.

## Reproduction

Run the unchanged pinned kernel compiler bootstrap first, then:

```sh
python3 -I -S -B tools/author_disk_init_shared_usercopy_transfer.py --check
python3 -I -S -B tests/disk_init_shared_usercopy_transfer_build_support.py \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/shared-usercopy-transfer-native
```

The output directory must be fresh. The report retains all source inputs,
the two identical empty-path compilations, sealed object identities, complete
linked text and standalone stack analysis. Full runtime stack composition
remains a separate requirement.
