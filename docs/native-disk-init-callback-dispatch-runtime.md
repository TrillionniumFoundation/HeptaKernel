# Callback dispatch in the default native runtime

One ordinary HIA dispatcher is appended to the existing 100-object runtime.
The original callback-finish provider stays at object index 90 and is reused
directly, without another compilation. Its source, ABI, complete machine body,
the original process-exit owner, and the captured-frame return sequence remain
unchanged.

## Native custody

The independent ordinary graph contains two objects, three ABI records and one
rel32 call. Only the caller is new. It is compiled twice with the qualified
disjoint compiler and admitted by the unchanged 24-object gate.

Bootcall authenticates the current 101-object inventory. Its three contributing
objects, eight metadata records, five external calls and 2,656 metadata bytes
remain unchanged. Timercall retains its fixed 99-object prefix and 672 metadata
bytes. The loader's historical 100-object inventory extension is preserved.
Both final ELF encodings bind complete graph text, the relocation and exact ABI
bytes. No mixed-profile 101-object prelink gate is claimed.

## Transport and semantics

Assembly first saves the full bridge RAX value in R9. The remaining words pass
the captured 160-byte frame, the original 512-byte runtime root and the matching
frame scalar. HIA classifies the bridge status by its low 32 bits, preserving
the previous semantics. Terminal classification returns canonical u64 action
16. Other nonzero bridge results retain the complete u64 value without root
access. Normal classification invokes the unchanged finish provider once.
Provider result exactly 16 becomes full-width -71 to prevent action collision.

The caller compares all 64 bits against action 16 and retains the original
terminal exit path. Its full-width refusal check precedes the original
captured-frame reload, saved-register restoration and RET. Neither scalar is
dereferenced by the coordinator.

## Physical and stack obligations

The image must authenticate the existing captured-frame slot, syscall stack
frame and runtime root, with their permissions, disjointness and capture path.
There are no new resident roots or enlarged stacks. The explicit syscall-exit
dispatch kind is hia-callback-dispatch-v1; the legacy checker default remains
available for historical images. The normal-return proof includes the complete
dispatcher-to-finish chain and callback epilogue.

Both callback paths retain 262,144 bytes and the three-times bound plus 4,096
reserve. Boot and first fault retain 65,536 and 16,384 bytes. The preparatory
comparison of 37 complete top-level runtime100 fields grants no new execution
credit.

## Qualification boundary

Fresh native, saved-readback, binding, stack and guest receipts must describe
the exact frozen runtime101 sources. They are published separately from this
implementation document. Standalone host results, predecessor guest counts,
assembly-only preparation and static CI adaptation are not current-image guest
qualification. Full Linux acceptance remains HOLD; SMP, scheduling, nested
NMI/FPU behavior and physical-hardware execution are not claimed.

## Concurrent main integration

The merged checker authenticates the ELF64/ELF32 encoding order, each callback
code symbol's `.text` ownership and the absence of removed assembly finish
labels in both images. It retains the complete physical containment check and
all 243 current binding controls. Historical callback-finish transport remains
available for explicit legacy fixtures. The two published report spellings
for bridge classification are checked consistently.

The main branch's independent offline binding suite lives in
`tests/test_disk_init_callback_dispatch_runtime_binding_contract.py`; the
existing similarly named runtime-binding script retains its 243-control CLI.
Both export-wrapper layouts have stack regression coverage. The complete ext2
workflow retains its 87 targets and additionally checks the exact 101-object
inventory before accepting its coordinated receipt.
