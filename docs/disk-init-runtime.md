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
`execve`, process creation or reaping. The sole init process has a native
exit/exit_group transition that closes its descriptors and enters a permanent
kernel stop. Whole-Linux acceptance remains **HOLD**.

## Build and executable identity

The default `make` target selects `disk-init-runtime`. Use the seven existing
compiler profiles listed in
[the build guide](build.md#build-the-standalone-disk-init-runtime). The
stable executable is `build/disk-init-runtime/kernel-multiboot.elf`; the
corresponding ELF64 image and source-bound report are alongside it. The build
does not start an emulator or generate a user program.

| Component | Native objects | Admission and binding |
| --- | ---: | --- |
| Disk, resident VFS and ELF providers | 32 | Existing gate32; complete closed graph |
| Multiboot/E820/resource, ELF-layout, user-page, descriptor and user-context publication | 8 | Existing gate24 with eight actual objects; complete closed graph |
| Privileged syscall, storage, descriptor, CR3, PIC and stop-report terminals | 10 | Separate profile and full native-text binding |

The two ordinary graphs have no cross-graph imports. The final build binds
all 50 objects, relocation targets, complete native text and ELF64/ELF32 load
bytes. Twenty external native call sites resolve to the declared exports.
The native frame bridge incorporates the original frame adapter locally.
The original four-object memory graph retains its independent admission; a
second gate24 admission adds the independent ELF-layout, user-paging,
descriptor and user-context owners without changing any memory object. The
eight-object graph has eleven ABI records and three external relocations.
There is no new unified or general
mixed-profile admission gate.

The ELF page coordinator replaces the original plan object while preserving
its entire public plan body and the unchanged fill object. The final ordinary
graph contains 70 ABI records and 46 external relocations. One call now owns
the five planning/filling operations and their 488-byte private work root.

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

After memory admission, the [native user-paging owner](native-disk-init-user-paging.md)
checks every entry of the six-page bootstrap table slab and publishes twelve
entries for the fixed code, data, stack and copy aliases. Its readonly request
is bound to the actual linked physical roots. The architecture caller checks
the returned status and calls the [native CR3 owner](native-disk-init-cr3-reload.md); the build verifies the actual
argument, status-guard and reload instruction bytes in both executable images.
Only then does it initialize the first-use 256-byte driver context and begin
device I/O. Failed memory admission leaves all user tables empty.

Publication uses byte stores at this exclusive boot boundary. No actor may
access the affected low or high aliases during publication or before the CR3
reload completes. Active code, stacks, request, receipt and table storage use
unaffected identity mappings below 4 MiB. Device actors and the user program
have not started; the diagnostic trap path uses those same unaffected kernel
roots. This does not qualify atomic live mapping updates or SMP shootdown.
It never starts the old 4–8 MiB foundation allocator exercise. Every fixed
region remains reserved for the lifetime of this one-processor runtime. On
storage failure it retains the context and pending DMA resources and stops
the processor; it does not claim a device reset or safe buffer recycling.

The low-memory root has an explicit trusted-loader precondition: the supplied
metadata must be readable, stable and disjoint from the bootstrap image.
Range checks alone do not prove physical provenance. This contract supports
the qualified Multiboot path; it does not accept UEFI or arbitrary layouts.

## Native descriptor construction and activation

The [descriptor owner](native-disk-init-descriptor-tables.md) executes after
entry to long mode and before the memory-admission phase. Its readonly
2,112-byte request names the exact linked GDT, contiguous IDT/TSS, fault stack
and 256 executable trap labels. HIA validates every target and initial table
byte before publishing the IDT gates, TSS and late GDT fields. The original
mode-entry GDT fields remain bootstrap data.

The architecture caller checks the constructor status, then invokes the
[native IDTR and task-register owners](native-disk-init-activation.md) from
unchanged `src/x86_idt_activate.hepta` and `src/x86_tss_activate.hepta`.
Both execute at CPL0 with interrupts disabled and each result is checked
before the next operation. There is no inline assembly `LIDT`/`LTR` fallback.
Both final images bind the constructor arguments, readonly descriptor pointer,
activation arguments and status guards to the actual linked native text.
Guest observers compare the full request, 4,272 table bytes and invocation
records, permitting only eligible hardware Accessed-bit changes and checking
the busy TSS descriptor exactly. Separate CPU observations bind the active
IDTR, GDTR and TR to the linked tables.
This is an exclusive startup operation; it does not provide atomic updates
of tables used by concurrent CPUs, NMIs or running processes.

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

Native metadata admission supplies the entry and program-header values.
The [native page coordinator](native-disk-init-elf-pages.md) creates all five
selectors, completes five native page plans and invokes the unchanged fill
provider for the code page and four data pages, including zero-filled
portions. Its three disjoint roots are the ELF envelope, the contiguous
20,480-byte destination and 488 bytes of private work. It reports counts and
the final phase in that work root. Provider refusal retains any earlier
publication; whole-loader atomic rollback is not claimed. The default
[native stack owner](native-disk-init-start-stack.md) publishes `argc = 1`,
`argv[0] = "/bin/init"`, a null argv terminator, an empty environment and the
existing auxiliary vector. Its initial RSP is `0x40002f40`; the argument lives
at `0x40002fc0` in a zero-padded 64-byte tail. The complete published tail is
192 bytes and RSP is 16-byte aligned. After full admission, the same native
owner initializes the complete 4,096-byte stack page; the architecture
adapter no longer clears the page in assembly. Refusals preserve the whole
page and receipt. Native user entry takes the actual
metadata entry and stack receipt. The [native fixed-layout owner](native-disk-init-elf-layout.md)
binds the returned metadata to the same immutable ELF, checks the fixed
placement and the complete file-backed program-header table, then constructs
the entire stack request including virtual `AT_PHDR`. The bootstrap supplies
buffer addresses; native HIA selects and publishes the user page-table entries.
This policy excludes dynamic linking and
arbitrary segment placement; booting init is separate from `execve`.

## Native initial user context

After successful stack construction, the
[native user-context owner](native-disk-init-user-context.md) admits three
disjoint roots: a readonly 64-byte physical request, the readonly 88-byte
startup record and an initially zero 176-byte context. The startup record is
the original adjacent `load_reply`, `stack_request` and `stack_receipt`;
assembly does not reconstruct their metadata. HIA checks their entry, PHDR
and stack-layout agreement, the linked image bounds, callback placement,
syscall-stack extent and context geometry before any publication.

The owner publishes the sixteen-byte GS callback descriptor followed by the
complete 160-byte initial user frame. All fifteen general-register slots
start at zero; RIP and RSP come from the admitted records, with CS `0x43`,
SS `0x3b` and RFLAGS `0x202`. The caller checks the result before invoking
native GS setup, syscall setup and user entry. Inline GS/frame construction
has been removed from the assembly adapter.

Every ordinary refusal preserves all three roots. The physical values in the
request do not establish pointer provenance by themselves: final-image
binding must identify the actual readonly request, executable callback,
stable startup records, syscall stack and mutable context. Publication remains
an exclusive boot operation, without concurrent readers or live context
replacement. It does not create a general Linux task or scheduler context.

## Persistent syscall path

The native syscall capture and user-frame profiles own privilege entry and
return. The bootstrap callback invokes the
[native frame bridge](native-vfs-frame-bridge.md) once per request. HIA owns
frame validation and snapshotting, resident VFS sequencing and full-width
result publication. Negative syscall results return to the program; they
are not kernel test failures.

The qualified path covers `read`, legacy `open`, `close`, `lseek`, `pread64`
and `dup`, with an unsupported-number `-ENOSYS` case. Qualification remains
tied to exercised operations and resident state. Linking a broader dispatcher
does not establish every Linux syscall.

The native frame bridge additionally dispatches `fstat` (5) directly to the
checked [resident metadata owner](native-vfs-fstat.md). The complete owner body
is bound inside the existing frame-bridge object, preserving the 32-object
ordinary graph and its prelink capacity. It reads the canonical FD/OFD/inode
graph and writes only the admitted 144-byte output span; it does not stage the
whole copy window or alter shared offsets. The separate process campaign
checks successful and refused metadata requests through actual CPL3 syscalls.

File calls through the resident VFS stage the complete 4,096-byte copy
window, which is resident and stable. The separate fixed process identity and
termination paths preserve that user window without copying it. This path does not claim faultable user-copy recovery, short-copy
semantics, zero-length no-touch behavior or arbitrary user buffers. The
16 KiB ELF data segment is separate from that fixed VFS window.

There is one bootstrap processor and one process, with no scheduling or
concurrent callbacks. A 32-byte native process record extends the frame-bridge
context to 13,712 bytes. Successful exit/exit_group closes all descriptors and
returns an internal terminal status to the kernel callback; it never returns
to CPL3. The callback records phase 16 and the low eight-bit exit status, then
halts. Failed cleanup and attempted re-entry into a terminal process fail closed. After the diagnostic IDT is installed, interrupts and
exceptions outside the configured native syscall entry cause a diagnosed
permanent stop. The early CPU, NXE and mode-switch prerequisites remain
explicit platform assumptions. A user program may
remain in its own loop. The bounded init exit transition does not implement
process creation, parent notification, signals or process reaping.

## Native stop reporting

`src/disk_init_stop_report.hepta` owns the fixed diagnostic strings, conversion
of both full-width `u64` values to sixteen lowercase hexadecimal digits, and
the output bytes on port `0xe9`. Its complete line preserves the existing
`disk-init stop phase=0x... status=0x...` format. The caller supplies the phase
and status; assembly retains exception transport, the decision to stop and the
terminal halt. The reporter does not deliver signals or recover from faults.

`make test-native-stop-report` checks the reporter independently, including
the complete output and its call contract. `make test-disk-init-stop-paths`
exercises actual exceptions in the default runtime. The [50-object checkpoint](../validation/native-disk-init-stop-report-20261212/README.md)
passes 38 runtime boots: twelve ordinary, twelve read-only-media, six process,
four CR3 refusal and four CPL3 exception boots. The exception observers check
all original integer registers, the full IST frame and exact restored stack,
as well as each complete 66-byte output line. The retained
[49-object PIC checkpoint](../validation/native-disk-init-pic-mask-20261212/README.md)
remains bound to its own image and cannot qualify the new reporter integration.

## Qualification boundary

`make test-disk-init-runtime` builds or revalidates the standalone image and
then launches the external QMP campaign. The observer creates different disk
programs after freezing the kernel image, inspects actual guest memory and
CPU state, and terminates its own QEMU processes. Expected results, disk
generation and completion checks remain outside the runtime image.

The campaign distinguishes successful execution from missing-file,
invalid-ELF, generic-admitted but fixed-layout-refused ELF, insufficient-RAM
and conflicting-loader-module refusals. A refusal must reach its diagnosed
stop while preserving ownership of resources already admitted. A missing
diagnostic, early crash, timeout or absent observation is not a passing boot.

Architecture assembly still handles the initial 32-bit handoff, mode switch,
early supervisor identity map, trap transport, callback
coordination and call marshalling. Descriptor construction and activation,
ELF-page coordination, fixed ELF-layout admission, initial-stack request
construction, initial GS/frame publication, late user page-table publication,
CR3 reload, PIC masking and stop-message formatting/output are now HIA. The
complete kernel rewrite requires removing these implementation islands and
integrating general memory, process, filesystem, driver and Linux ABI
behavior. A usable disk-init build target does not close those broader gates.
