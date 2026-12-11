# Standalone disk-init runtime

The disk-init target builds a kernel image independently of a test program or
disk. At boot it admits the actual Multiboot handoff, reserves its physical
resources, reads a disk snapshot through native HIA VirtIO code, loads
`/bin/init` from ext2, and enters that program at CPL3. A persistent callback
routes subsequent system calls through the native resident VFS bridge.

The image has no expected syscall-result table, fixed test call quota,
user-visible completion interrupt or debug-exit success path. It keeps
diagnostic phase, error and call counters in its own resident memory. An
external test process may inspect those records through QMP, but the runtime
does not consult the observer or wait for an observer completion token.

This is a bounded single-process x86-64 runtime. It does not provide a
general Linux process environment, scheduler, dynamic address-space manager,
`execve`, or Linux process exit. Whole-Linux acceptance remains **HOLD**.

## Build and executable identity

The default `make` target selects `disk-init-runtime`. Use the seven existing
compiler profiles listed in
[the build guide](build.md#build-the-standalone-disk-init-runtime). The
stable executable is `build/disk-init-runtime/kernel-multiboot.elf`; the
corresponding ELF64 image and source-bound report are alongside it. The build
does not start an emulator or generate a user program.

| Component | Native objects | Admission and binding |
| --- | ---: | --- |
| Disk and resident VFS providers | 28 | Existing gate32; complete closed graph |
| ELF preparation coordinator and providers | 5 | Existing gate24; complete closed graph |
| Multiboot/E820/resource admission | 4 | Existing gate24 with four actual objects; complete closed graph |
| Privileged syscall, frame and storage terminals | 6 | Separate profile and full native-text binding |

The three ordinary graphs have no cross-graph imports. The final build binds
all 43 objects, relocation targets, complete native text and ELF64/ELF32 load
bytes. Ten assembly call sites resolve to the declared native exports.
There is no new 43-object or general mixed-profile admission gate.

The build report says `BUILT`, with `runtime_qualified: false`. Only a
separate guest campaign can qualify execution. Repeating the Make target
revalidates the selected immutable revision before reuse. A changed input or
compiler request creates a new revision; unsuccessful attempts retain their
evidence and do not replace the selected revision.

## Loader handoff and lifetime ownership

The bootstrap saves the actual incoming EAX/EBX and creates only mappings,
stacks, descriptors and bookkeeping inside its linked image before memory
admission. It calls `native_disk_boot_memory` with the actual handoff,
the linked kernel bounds, an identity-mapped low-memory view, and a separate
read-only view after the image for additional loader metadata. The HIA
owner admits that additional RAM before reading it, validates metadata,
canonicalizes the raw map, checks usable RAM coverage and excludes retained
loader/module reservations.
See [the memory-admission contract](native-disk-boot-memory.md).

| Physical ownership | Extent |
| --- | --- |
| Linked image and all resident roots | `[0x100000, __kernel_end)`, ending by `0x3ff000` |
| Additional immutable loader metadata | `[__kernel_end, 0x3ff000)` |
| DMA and boundary pages | `[0x3ff000, 0x40a000)` |
| Driver context and boundary pages | `[0x4ff000, 0x501000)` |
| Disk snapshot and boundary pages | `[0x7ff000, 0xc01000)` |

Only after successful admission does the bootstrap initialize the first-use
256-byte driver context, install the user-copy alias and begin device I/O.
It never starts the old 4–8 MiB foundation allocator exercise. Every fixed
region remains reserved for the lifetime of this one-processor runtime. On
storage failure it retains the context and pending DMA resources and stops
the processor; it does not claim a device reset or safe buffer recycling.

The low-memory root has an explicit trusted-loader precondition: the supplied
metadata must be readable, stable and disjoint from the bootstrap image.
Range checks alone do not prove physical provenance. This contract supports
the qualified Multiboot path; it does not accept UEFI or arbitrary layouts.

## Disk and ELF contract

The storage path reads a fixed 4 MiB snapshot through the qualified legacy
VirtIO block interface. The filesystem must fit that snapshot and satisfy the
read-only ext2 parser's revision, block-size and feature checks. This does not
mount a general writable ext2 filesystem.

The initial namespace requires two regular files, `/vfs/alpha.bin` and
`/vfs/beta.bin`, each at most 4,096 bytes. Native import validates both files
and creates private resident VFS copies named `alpha` and `beta`. The initial
ELF is read separately from `/bin/init` through the same ext2 parser. It is
never embedded in the kernel image.

The runtime accepts a fixed ELF64 x86-64 `ET_EXEC` layout. Its program-header
table starts at file offset 64, with two 56-byte entries. The complete file
must fit the 65,536-byte input buffer. The first segment must include the ELF
and program headers in its file-backed bytes.

| Region | User virtual address | Size | Permissions / source |
| --- | --- | ---: | --- |
| First `PT_LOAD` | `0x40000000` | 4 KiB memory | Read/execute; file offset 0 |
| Unmapped gap | `0x40001000` | 4 KiB | No user mapping |
| Initial stack | `0x40002000` | 4 KiB | Read/write, non-executable; native stack owner |
| Stack guard | `0x40003000` | 4 KiB | No user mapping |
| Second `PT_LOAD` | `0x40004000` | 16 KiB memory | Read/write, non-executable; file offset 4,096 |
| VFS copy window | `0x600000` | 4 KiB | Read/write, non-executable; separate resident backing |

One [native HIA preparation owner](native-elf64-fixed-prepare.md) now performs
metadata admission, fixed placement validation, virtual `AT_PHDR` translation,
all five page plans and fills, and complete initial-stack preparation. It
publishes the final entry, stack pointer and layout receipt after successful
preparation. Its 98,304-byte work allocation contains the code, four data
pages and stack in aligned disjoint subregions; private scratch remains
outside the user mappings.

The bootstrap calls that owner once, then installs user code/data/stack PTEs
only after a zero result and valid final receipt. Native CPU entry uses the
receipt's actual RIP/RSP. The assembly no longer reads ELF headers or sequences
the admission, plan, fill and stack providers. It retains CPU mapping and
entry marshalling. The work allocation remains owned while those pages are
mapped; its receipt cannot be cleared for reuse. This policy excludes dynamic
linking and arbitrary segment placement; booting init is separate from `execve`.

## Persistent syscall path

The native syscall capture and user-frame profiles own privilege entry and
return. The bootstrap callback invokes the native frame adapter, resident VFS
bridge and native return adapter on each request. Negative syscall results
return to the program; they are not kernel test failures.

The qualified path covers `read`, legacy `open`, `close`, `lseek`, `pread64`
and `dup`, with an unsupported-number `-ENOSYS` case. Qualification remains
tied to exercised operations and resident state. Linking a broader dispatcher
does not establish every Linux syscall.

Each call stages the complete 4,096-byte copy window, which is resident and
stable. This path does not claim faultable user-copy recovery, short-copy
semantics, zero-length no-touch behavior or arbitrary user buffers. The
16 KiB ELF data segment is separate from that fixed VFS window.

There is one bootstrap processor and one process, with no scheduling or
concurrent callbacks. After both the diagnostic IDT and TSS activation have
completed, interrupts and exceptions outside the configured native syscall
entry cause a diagnosed permanent stop. The earlier bootstrap, including the
interval between loading the IDT and activating the TSS, remains outside this
diagnostic guarantee. The early CPU, NXE and mode-switch prerequisites remain
explicit platform assumptions. A user program may
remain in its own loop; that is not Linux `exit` or process reaping.

## Qualification boundary

`make test-disk-init-runtime` builds or revalidates the standalone image and
then launches the external QMP campaign. The observer creates different disk
programs after freezing the kernel image, inspects actual guest memory and
CPU state, and terminates its own QEMU processes. Expected results, disk
generation and completion checks remain outside the runtime image.

The campaign distinguishes successful execution from missing-file,
invalid-ELF and insufficient-RAM refusals. A refusal must reach its diagnosed
stop while preserving ownership of resources already admitted. A missing
diagnostic, early crash, timeout or absent observation is not a passing boot.

Architecture assembly still handles the initial 32-bit handoff, mode switch,
descriptor/page-table setup and call marshalling. The
complete kernel rewrite requires removing these implementation islands and
integrating general memory, process, filesystem, driver and Linux ABI
behavior. A usable disk-init build target does not close those broader gates.
