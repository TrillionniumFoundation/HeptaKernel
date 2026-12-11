# Execute an ext2 disk ELF through native HIA

This composition reads `/bin/init` from a real ext2 disk, validates and fills
its ELF pages with native HIA, constructs its initial stack with native HIA,
and enters the actual ELF entry point at CPL3 through native HIA IRET. The
same frozen boot image executes independently generated file contents on PC
and Q35. Process-visible `execve` and default kernel boot remain separate.

## Native components

| Native owner | Executed responsibility |
| --- | --- |
| Snapshot coordinator and original virtio driver | Initialize and read the full 4 MiB disk |
| `ext2_readonly` | Stat and read the actual `/bin/init` filesystem bytes |
| `elf64_load_segments` | Validate the full ELF header and load segments |
| `elf64_page_plan` | Construct each page-copy envelope |
| `elf64_page_fill` | Materialize file bytes and zero BSS |
| `elf64_start_stack` | Construct the initial stack and auxiliary vector |
| `x86_iret_user` | Enter the loaded entry point at CPL3 |

The four Core ELF helper bodies are unchanged. Their build adapter replaces
only the profile header and first exported function definition, using the
existing pinned borrowed-view compiler. The snapshot and IRET use the existing
pinned kernel compiler. Original and transformed sources and twice-identical
objects are retained.

Assembly supplies Multiboot setup, bounded placement policy, page tables/TSS,
an observation gate and byte collection. The layout has an RX code page at
`0x1000000`, an RW/NX data page at `0x1001000`, and an RW/NX stack page at
`0x1003000`. The intervening guard PTE is absent. These pages are disjoint from
the resident disk snapshot and other buffers. This is an explicit two-PT_LOAD
layout, not a general process address-space owner.

## Actual disk-dependent execution

Both boot variants are frozen before any user ELF or disk is generated. Each
file receives independent code immediates, data bytes and an observation token.
The 1 KiB and 4 KiB filesystem cases have different ELF entry offsets, producing
entry addresses `0x1000100` and `0x1000180` from the actual disk headers.

The loaded program computes from its code immediate and 256 disk-sourced data
bytes, incorporates the ELF entry read from the native auxiliary vector, reads
zero-initialized BSS and writes its result there. It reads actual code/stack
selectors and enters a DPL3 `int 0x80` observation gate, which records the actual
privilege-transition frame and registers. This gate is a test interface, not a
Linux syscall implementation.

The host independently checks the computed result, token, BSS, auxiliary vector,
CS/SS/RIP/RSP/RFLAGS, complete prepared/final user pages, the user page table,
the complete loaded ELF, resident disk snapshot and unchanged backing disk.
Native text, actual CALL targets, allocated sections and load segments are bound
in both the ELF64 executable and converted ELF32 boot image.

The retained `disk/manifest.json` describes the base filesystem before the
executable is inserted. `disk/executable-fixture.json`, each case report and
the top-level report bind the final executable disk. Both stages are retained
without rewriting their original hashes. The current fixed buffer intervals
were independently checked for separation; the shared executable-binding
flag alone only checks boot segments below `0x300000`, not general ownership.

## Retained result

The [December 11 evidence](../validation/native-ext2-exec-20261211/) records:

| Observation | Result |
| --- | ---: |
| Successful fresh guest processes | 6 |
| Actual CPL3 executions | 4 |
| Exact native ELF-format refusals before user entry | 2 |
| Native objects bound | 7 |
| Completed sector reads | 49,152 |
| Complete backing-disk bytes compared | 25,165,824 |
| Complete resident snapshot bytes compared | 25,165,824 |
| Actual disk ELF bytes compared | 26,112 |
| Retained artifacts reread | 557 |

Positive cases run on both boards with 1 KiB and 4 KiB blocks. The invalid-magic
pair reads real disk files and observes exact native result `2`, with zero
page-plan, page-fill, stack, IRET or CPL3 executions. Generic faults and timeouts
cannot satisfy this expected refusal.

```sh
make test-native-ext2-exec \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  QEMU=/path/to/qemu-launcher QEMU_BINARY=/path/to/qemu-system-x86_64 \
  NATIVE_EXT2_EXEC_OUTPUT=build/ext2-exec
```

The read campaign's `MKE2FS`, `DEBUGFS` and `E2FSCK` overrides are supported.
Use a fresh output directory. The dedicated workflow executes this composition
after the host and device read campaigns.

VFS `execve`, task replacement/lifetime, general permission enforcement,
arbitrary ELF layouts, dynamic linking, concurrent ownership and default-boot
adoption remain open. This establishes one real storage-to-user execution path;
it closes no complete Linux obligation. Full Linux acceptance is **HOLD**.
