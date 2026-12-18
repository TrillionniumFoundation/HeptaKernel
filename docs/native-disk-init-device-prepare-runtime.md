# Native disk-init device preparation runtime

The runtime appends one ordinary HIA object to its authenticated 95-object
descriptor-start predecessor. It has 96 native objects and 25 assembly call
sites. Existing native providers remain byte-for-byte unchanged.

## Component and production handoff

The released hepta.hia.program.disjoint.v1 owner takes mutbuf512 and mutbuf256,
has no imports, and returns u64 with read/write/trap effects. Incorrect lengths
return u64(-22) before any access. For exact shapes the owner zeroes all 256
device bytes, sets runtime offset 144 to 1, sets phase at offset 16 to 3, wraps the
u64 snapshot count at offset 48, and returns zero. The other 488 runtime bytes
remain unchanged. It performs no device I/O and does not call snapshot.

Assembly passes all four ABI words and checks the full 64-bit result. Only
paging-activate success reaches preparation; only preparation success reaches
the unchanged snapshot arguments and original native_vfs_snapshot call.
HIA owns the former rep stosq clearing and three assembly publications.
Publication is sequential; no atomic multiword update or identical
intermediate instruction timing is claimed.

## External RAM authority

The runtime view is the existing exec_fetch_context/runtime_state 512-byte root
inside the writable ELF PT_LOAD. The device view is the existing ordinary-RAM
context at [0x5f0000,0x5f0100). Its complete permanent reservation is
[0x5ef000,0x5f1000), including the guard padding.

The device view is outside every ELF PT_LOAD and resident root. The physical
binder records it separately and adds no allocation, resident root or address
relocation. It binds the native memory-admission reservation and receipt
offsets 96/104, excludes all four stacks and other resources, and proves that
the two mutable views are disjoint. Lengths alone do not establish physical
RAM ownership.

Device memory uses unchanged supervisor writable identity PDE 2 below 0x600000.
Page publication changes PDE 3 and preserves that translation. The bootstrap
and native paging bindings establish the static contract; actual CR3 and page
table observations remain required. The guest observer compares all 3072
entries and records the device view's first and last identity translations.
RAM usability and permanent ownership come from native memory admission,
separately from translation. The device view has no ELF BSS or initial
zero-value assumption.

## Native custody and metadata

The predecessor is an exact-path, byte-length and SHA-256 authenticated JSON
report. All 95 object paths, hashes, compiler identities and qualifications are
retained. One import-free caller is appended. Its closed ordinary graph has
one object, one ABI record and zero external relocations, with gate capacity 24.

Both ELF encodings bind the entire new object text and its absence of external
relocations. Its text is disjoint from all 95 prior objects. Ordinary graph sizes
gain [1]. Bootcall contributors remain at indices 91/92/93; the complete section
retains 2656 bytes, eight records and five calls, while the authenticated input
inventory becomes 96. Historical binders receive that complete inventory
through checked prefixes. Compiler-locked inputs and privileged terminals
remain unchanged.

## Evidence scope

Component and production-fragment host checks use ordinary buffers and normal
contract outcomes. Static consistency checks bind physical views, production
bytes, object inventories and complete metadata. They supply no guest
execution credit or full 96-object runtime qualification.

Complete acceptance requires the frozen runtime, all four stack gates with
unchanged capacities and the 3x+4096 rule, historical bindings, real CR3-refusal
and stop paths, normal/process/readonly boots, and timer boots. Existing
observers retain complete runtime diagnostics, device context, DMA/snapshot
results and untouched reservation padding.

This fixed one-BSP preparation step does not add general scheduling, SMP,
a general driver model or complete Linux semantics. Full-Linux acceptance
remains HOLD.
