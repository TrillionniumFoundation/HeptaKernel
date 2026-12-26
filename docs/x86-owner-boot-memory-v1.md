# Discovering the owner work page from Multiboot

This separate guest replaces the [preseeded allocator](x86-owner-pmm-job-v1.md)
initialization with three native HIA calls on the first fresh job stack.
The original preseeded build and its tests remain available. The task
stacks stay permanently allocated in both configurations.

## Inputs and exclusions

The same 32-bit bootstrap checks the loader magic and leaves EBX intact.
The first instruction after the 64-bit stack setup stores that Multiboot
information pointer. The linked stack checker validates the bootstrap
bytes, the EBX store destination and the assembled layout.

1. The new HIA entry reads a 1 MiB low-memory view, a 32-byte caller
   descriptor and an empty 8 KiB work buffer. It checks the map flag,
   header and map extents, disjointness, absence of loaded modules and
   each legacy 20-byte record payload. It supports 1 to 128 records.
   Unknown layouts, truncated records and dirty buffers refuse.
2. HIA copies the actual map and constructs requests for the unchanged
   Multiboot decoder and multi-arena initializer. The allocator window
   covers the first 4 MiB. Its two explicit reservations cover all bytes
   before the work page and all bytes after it within that window. This
   excludes the kernel, owner stacks, adjacent reserved page, allocator
   metadata and the discovery buffers. The new BSS is 86,048 bytes.
3. The decoder supplies normalized 24-byte records with the legacy enabled
   attribute. The initializer computes available memory against both
   exclusions. A usable work page produces one 105-byte arena with one
   free page. The caller checks both status returns. The job checks the
   exact arena shape before submitting an allocation request.
4. The builder removes the private seeding branch and its function from
   the specialized job source. Its expected arena has one page at index
   zero. Each job still allocates, uses, scrubs and returns the page.
   The second job uses the first job's released metadata.

Only this linker-owned page may become available. Fixed caller addresses,
identity mapping, stable normal RAM and a single BSP are prerequisites.
The parser checks the legacy Multiboot form used by these guests. No
general host memory inventory, stack release, preemptible allocator or
default disk-init integration follows.

## Verification

Use the same locked core v8 and kernel-tlb compilers as the preseeded
guest. Each fresh build requires a new output directory.

~~~sh
python3 tests/test_x86_owner_boot_memory.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/discovery-host
python3 tests/test_x86_owner_boot_memory_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/discovery-irq
python3 tests/test_x86_owner_boot_memory_qemu.py \
  --verify --qemu "$QEMU" --output build/discovery-irq
python3 tests/test_x86_owner_boot_memory_controls.py --output build/discovery-irq
python3 tests/test_x86_owner_composed_stack.py build/discovery-irq
~~~

The host test compared all request, response and state bytes, including
guard regions. It observed 17 successful native calls and 40 refusals.
The cases include a 128-row map, a one-byte reserved overlap, holes,
missing flags, nonempty modules, malformed rows and stale work buffers.

The ELF32 image SHA-256 was
`778213bd680f21619dedf31b39dc66bc35d7bf2683fcb8fa6787c1e61b9570b6`.
QMP binds the low-memory, executable image and BSS dumps to the same
stopped interval. Replay independently reconstructs every byte of the
8 KiB request workspace from the low-memory map, validates both reserved
ranges and requires the page to fall entirely within usable memory.

| Board | Map records | IRQs | Available pages | Allocations | Releases |
| --- | ---: | ---: | ---: | ---: | ---: |
| PC | 7 | 9 | 1 | 2 | 2 |
| Q35 | 9 | 9 | 1 | 2 | 2 |

Both saved replays passed. The evidence reader rejected 71 altered
records per board. An earlier Q35 attempt refused the unchanged PIT
ratio check before IRQ admission. The [linked stack analysis](x86-owner-composed-stack.md)
binds all 14 native objects and bounds the largest job at 10,704 bytes.
