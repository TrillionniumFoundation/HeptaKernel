# Standalone disk-init runtime

The disk-init target builds a kernel image independently of a test program or
disk. At boot it admits the actual Multiboot handoff, reserves its physical
resources, initializes a bounded physical-page allocator, claims six pages for
its stack, code and data, reads a disk snapshot through native HIA VirtIO code, loads
`/bin/init` from ext2, and enters that program at CPL3. A persistent callback
routes file and fixed-process calls through the native resident VFS bridge
and bounded anonymous `mmap`/`mprotect`/`munmap` calls through a native transaction owner.
The protection subset is NONE, read-only and read/write, always NX; physical
ownership and contents are retained during permission changes.
The native IRQ path services the PIT during user execution and rearms it
continuously, using an IRQ stack separate from the syscall stack.

The image has no expected syscall-result table, fixed test call quota,
user-visible completion interrupt or debug-exit success path. It keeps
diagnostic phase, error and call counters in its own resident memory. An
external test process may inspect those records through QMP, but the runtime
does not consult the observer or wait for an observer completion token.

This is a bounded single-process x86-64 runtime. It does not provide a
general Linux process environment, scheduler, general address-space manager,
`execve`, process creation or reaping. The sole init process has a native
exit/exit_group transition that closes its descriptors and enters a permanent
kernel stop. Whole-Linux acceptance remains **HOLD**.

## Build and executable identity

The default `make` target selects `disk-init-runtime`. Use the ten locked
compiler profiles listed in
[the build guide](build.md#build-the-standalone-disk-init-runtime). The
stable executable is `build/disk-init-runtime/kernel-multiboot.elf`; the
corresponding ELF64 image and source-bound report are alongside it. The build
does not start an emulator or generate a user program.

| Component | Native objects | Admission and binding |
| --- | ---: | --- |
| Disk, resident VFS and ELF providers | 32 | Existing gate32; complete closed graph |
| Multiboot/E820/resource, ELF-layout, user-page, descriptor and user-context publication | 8 | Existing gate24 with eight actual objects; complete closed graph |
| PMM coordinator, six-page user-memory claim, multi-arena initializer and allocator | 4 | Separate existing gate24 admission; seven ABI records and three external relocations |
| Anonymous mapping and shadow-table policies | 2 | Separate existing gate24 admission |
| Anonymous PMM/book ownership reconciliation | 1 | Separate existing gate24 admission; read-only roots |
| Unique ordinary owned-buffer I/O and fstat providers | 7 | Separate gate24 admission of nine objects, with two complete-object-identical shared providers |
| Privileged syscall, storage, descriptor, CR3, PIC, stop-report, timer/IRQ, loader-alias retirement, anonymous publication, page clearing and owned-page copying | 17 | Separate profiles and full native-text binding |
| Composed VM transaction and syscall-frame owner | 1 | Exact VM-view metadata, ordinary-provider signatures, complete text and relocation binding |
| Composed owned-buffer sequential I/O and fstat frame owner | 1 | Separate user-view metadata contract and exact ordinary/privileged import binding |

The six ordinary closures retain their existing native gate limits. The final build
binds all 73 objects, relocation targets, complete native text and ELF64/ELF32
load bytes. Twenty-five external native call sites resolve to the declared
exports. The composed VM caller retains the complete transaction body and
incorporates the original frame adapter through private function renaming.
Its ordinary imports resolve to the independently admitted providers, including
the original VFS frame bridge. Only the two exact privileged imports declared
by the VM-view profile may resolve to the publication and page-clear owners.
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

Builds, cache readbacks and explicit saved-report verification run in separate
process sessions. After normal completion, failure, timeout or a Python
interruption, the wrapper terminates that stage's process group before reaping
its leader. `waitid(WNOWAIT)` retains the leader's
PID until cleanup, so an old group number is never signalled after its leader
has been reaped. Child processes that deliberately start another session remain
outside this cleanup policy. The shared implementation is included in the
runtime source inventory. The process regression suite executes real bounded
host children, including a descendant that ignores SIGTERM; it starts no guest.

The historical [58-object retirement receipt](../validation/native-disk-init-loader-alias-retire-20261212.json)
binds 183 runtime inputs and ELF32 SHA-256
`75c36e640d818b3e6bba69722a62fc794dd783e22cbc4c885de09dcc4fb5155d`:
1,558,768 bytes, with the linked image ending at `0x358000`. The Make/cache
upgrade preserves 2,059 previous-revision files and reproduces both ELF
encodings byte for byte. Its repeat creates no new revision or QEMU boot.
The later [anonymous-runtime contract](native-disk-init-anon-runtime.md)
records the 64-object image and its separate execution qualification. Results
for the older image are not counted as tests of the anonymous-memory path.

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
| Linked image and fixed resident roots | `[0x100000, __kernel_end)`, ending by `0x3ff000` |
| Additional immutable loader metadata | `[__kernel_end, 0x3ff000)` |
| DMA and boundary pages | `[0x3ff000, 0x40a000)` |
| Driver context and boundary pages | `[0x4ff000, 0x501000)` |
| Disk snapshot and boundary pages | `[0x7ff000, 0xc01000)` |
| Allocated user stack, code and data backings | Six independent admitted 4 KiB PMM pages inside `[0xc01000, 0x4000000)`, retained for the boot |
| Bounded anonymous user pages | Up to 64 additional PMM pages in the same admitted pool; privately staged allocation and release, with separate ownership reconciliation |

After memory admission, the [native PMM owner](native-disk-init-pmm.md)
constructs its allocator metadata and final receipt from the original
immutable boot work. The [native user-memory claim](native-disk-init-user-memory-claim.md)
then allocates six independent pages using private current/previous metadata
stages, reconciles each transition and publishes one ownership receipt. The
[native user-paging owner](native-disk-init-user-paging.md) checks every entry
of the six-page bootstrap table slab and publishes seventeen entries for the
user pages, copy aliases and five supervisor RW+NX loader aliases. Its
320-byte read-only view contains a fixed 64-byte header and the original
adjacent 256-byte claim receipt. Header offsets 32, 40 and 48 remain zero;
only the validated claim supplies the six physical addresses. The architecture caller checks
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

After the native ELF page owner finishes all five fills, a separate
[native retirement owner](native-disk-init-loader-alias-retire.md) validates
the complete post-paging slab and clears only the five loader-alias leaves.
Its same-root reload and receipt publication finish before phase 9 and stack
initialization. Both `0x610000..0x615000` and their shared high-half mirrors
become absent. All six physical allocations, user PTEs and supervisor identity
aliases remain. The operation provides neither frame reclamation nor global
W^X. Its two 32-bit stores per word require exclusion of all alias users,
including NMI/reentrant users, throughout retirement and reload.

After loader-alias retirement, the anonymous initializer attaches an empty
shadow table to user PDE 1. Two resident 4 KiB tables alternate for the
64-page user window `[0x40200000,0x40240000)`. An 81,920-byte composite context
contains the 40,960-byte VM context, immutable original pool and claim roots,
the paging header and the retained VFS/frame context. Its children have exact
offset and containment checks; unrelated resident roots remain disjoint.

The native VM route captures the original integer frame, normalizes the syscall
number to 32 bits and maps arguments in `rdi/rsi/rdx/r10/r8/r9` order. It admits
only anonymous private RW mappings with zero hint and offset. New pages are
cleared before publication. Unmapping removes the live entries and reloads the
same CR3 before the official allocator state exposes the released frames for
reuse. All six initial owners remain retained. This exclusive single-BSP
transaction does not provide concurrent unmap, SMP shootdown, general VMAs,
fault handling, file mappings or process-exit address-space reclamation.
Sequential `read` and `write` now admit buffers in the initial process pages
and this bounded anonymous window through an ownership planner and a native
physical-copy terminal. An operation transfers at most 4,096 bytes and may
span two independently owned frames. The legacy copy window retains its
previous route. The fstat branch stages 144 bytes before planning and writes
the admitted owned-page prefix, returning zero only after a full copy. It
preserves the original request, descriptor state and OFD cursor. Positional I/O
and pathname buffers still use their previous limits; see [the owned-buffer contract](native-disk-init-usercopy-frame.md).

The low-memory root has an explicit trusted-loader precondition: the supplied
metadata must be readable, stable and disjoint from the bootstrap image.
Range checks alone do not prove physical provenance. This contract supports
the qualified Multiboot path; it does not accept UEFI or arbitrary layouts.

## Native bounded PMM initialization

`native_disk_init_pmm` executes once after successful memory admission and
phase 2, before user-paging publication, CR3 reload or device initialization.
Its three roots are the original readonly 16,384-byte `boot_work`, a disjoint
12,288-byte work root and a disjoint 4,096-byte metadata root. The latter two
remain inside the reserved linked kernel image. The final-image binder checks
the actual argument addresses, exact lengths, invocation record and full-width
status guard in both executable encodings.

The coordinator constructs a native discovery packet from the actual admitted
canonical E820 rows and every retained module record. It considers only
`[0xc01000, 0x4000000)`, reserves the entire lower prefix and subtracts module
payloads and enabled nonusable firmware intervals. Only complete usable pages
enter the result. The subset can contain at most 13,311 pages in 32 arenas;
it is not a claim that all physical RAM is free or managed.

The original `pmm_multi_init` and `pmm_multi_arena` bodies form a separate
initialization subgraph with the coordinator; the six-page user-memory
consumer is the fourth object. Discovery first measures the exact
metadata size, then initializes that size inside private staging and performs
a read-only free-count query. Only reconciled results are copied into the
public metadata prefix. The 128-byte receipt occupies work offset zero and
its `HKPMM001` magic is published last. The initially zero metadata tail and
all unused work regions remain unchanged. Early refusal preserves the whole
work root; provider refusal may change private scratch but preserves public
metadata and receipt. Publication requires an exclusive one-BSP boot boundary
and does not provide an atomic live allocator replacement.

The historical [56-object PMM receipt](../validation/native-disk-init-pmm-20261212.json)
records ten PC/Q35 boots: eight successful initializations at 16/32/64/96 MiB
and two 8 MiB memory-admission refusals. Successful user programs execute
616 syscall/return pairs and receive 2,912 actual CPL3 IRQs, with 73 additional
idle IRQs while PMM state remains unchanged. Four real modules are retained
and represented in the packets; their actual loader addresses are below
the allocator window. Separate native host cases exercise in-window module
exclusions. That checkpoint performs no guest allocation/free operation or
physical-frame access through the allocator. The later
[single-stack checkpoint](native-disk-init-stack-claim.md#executed-evidence)
has its own historical 57-object image. The current runtime claims six
initial user pages; original PMM work remains immutable while the initial
official metadata records those six occupied pages. Anonymous transactions
can subsequently add and release their own page owners. Every initial claim remains held after later
startup refusal or process exit, with no release or allocator reset. The
[historical six-page evidence](native-disk-init-user-memory-claim.md#executed-evidence)
records ten PMM boots with 48 actual page allocations, two early memory
refusals, 616 syscall/return pairs, 3,072 CPL3 IRQs and 76 further idle IRQs.
Ordinary, process, stop-path and CR3-refusal regressions bring the checkpoint
to 36 executions and 192 held pages across 32 claiming boots, with zero frees.
The historical [retirement checkpoint](native-disk-init-loader-alias-retire.md#executed-evidence)
separately records 40 boots, 1,074 syscalls, 1,068 returns and 216 allocations
across 36 claiming boots, with zero frees. Its 28 retirement calls contain
24 successes and four refusals; fourteen boots stop before that call.
The PMM matrix observes 2,949 CPL3 IRQs, including 74 resumed idle IRQs while
retired aliases stay absent and all six frame owners remain intact. See the
[complete PMM contract](native-disk-init-pmm.md) for root layouts, host evidence
and the remaining memory-management boundary.

The preceding r5 [anonymous-memory receipt](../validation/native-disk-init-anon-runtime-20261212.json)
records 56 boots, 1,514 syscall captures and 1,508 returns across its lifecycle
and regression campaigns. Four anonymous-lifecycle boots complete 132 calls,
check 808 whole pages for zero contents and end with exactly the initial six
owners. The independent model reconciles 808 allocation and release events;
the actual user programs also verify 1,126 whole-page pattern reads. The
ten-boot PMM matrix for this image retains 48 initial allocations across eight
successful admissions, observes 3,108 CPL3 IRQs and 74 additional idle IRQs,
and has two expected early memory-admission refusals. General memory ownership
and reclamation remain outside this bounded anonymous window.

The current [permission-lifecycle receipt](../validation/native-disk-init-mprotect-20261212.json)
qualifies the 64-object image with bounded `mprotect` and repeats the preceding
regression set. It records 60 boots, 1,654 syscall captures and 1,648 returns,
including four protection boots with 84 protection requests. Fourteen of the
independently modeled protection commits return `ENOMEM` after publishing a
valid prefix; early refusals preserve official state. All 63 other native
objects remain byte-identical. The final PMM matrix observes 2,909 CPL3 IRQs
plus 71 additional idle IRQs. See [the current protection contract](native-disk-init-mprotect.md)
for complete state/table checks, retained physical contents, arithmetic limits
and that campaign's absence of deliberate permission faults.

The later [permission-fault campaign](native-disk-init-mprotect-faults.md)
uses the identical image for four actual RO-write/NONE-read faults on PC/Q35.
It verifies exact fault and stop records while retaining and comparing all
nine actual owners, including three anonymous pages. Its separate receipt
records 20 new boots and 456 syscall/return pairs when the two default-observer
regression suites are included. The previous 60 boots are not recounted.
This qualifies bounded permission enforcement and live-owner observation;
the terminal handler still does not recover, deliver a signal or restart a
syscall.

## Native descriptor construction and activation

The [descriptor owner](native-disk-init-descriptor-tables.md) executes after
entry to long mode and before the memory-admission phase. Its readonly
2,128-byte version-2 request names the exact linked GDT, contiguous IDT/TSS,
fault stack, dedicated IRQ stack and 256 executable targets. Its ten-word
header occupies 80 bytes. Vector 32 names the direct native IRQ entry and
uses IST 0; all other vectors retain the diagnostic trap labels and IST 1.
TSS.RSP0 names the 262,144-byte IRQ stack, while IST1 names the separate
16,384-byte fault stack. HIA validates every target and initial table byte
before publishing the IDT gates, TSS and late GDT fields. The original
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
| First `PT_LOAD` | `0x40000000` | 4 KiB memory | Read/execute; claimed code page, file offset 0 |
| Unmapped gap | `0x40001000` | 4 KiB | No user mapping |
| Initial stack | `0x40002000` | 4 KiB | Read/write, non-executable; PMM claim and native complete-page stack owner |
| Stack guard | `0x40003000` | 4 KiB | No user mapping |
| Second `PT_LOAD` | `0x40004000` | 16 KiB memory | Read/write, non-executable; four claimed pages, file offset 4,096 |
| VFS copy window | `0x600000` | 4 KiB | Read/write, non-executable; separate resident backing |

Native metadata admission supplies the entry and program-header values.
The [native page coordinator](native-disk-init-elf-pages.md) creates all five
selectors, completes five native page plans and invokes the unchanged fill
provider for the code page and four data pages, including zero-filled
portions. Its three disjoint roots are the ELF envelope, the contiguous
20,480-byte virtual destination at supervisor RW+NX aliases
`0x610000..0x615000`, and 488 bytes of private work. The five underlying
physical pages are independently allocated; no static code/data backings or
physical-contiguity assumption remain. It reports counts and
the final phase in that work root. Provider refusal retains any earlier
publication; whole-loader atomic rollback is not claimed. The default
[native stack owner](native-disk-init-start-stack.md) publishes `argc = 1`,
`argv[0] = "/bin/init"`, a null argv terminator, an empty environment and the
existing auxiliary vector. Its initial RSP is `0x40002f40`; the argument lives
at `0x40002fc0` in a zero-padded 64-byte tail. The complete published tail is
192 bytes and RSP is 16-byte aligned. After full admission, the same native
owner initializes the complete 4,096-byte stack page; the architecture
adapter no longer clears the page in assembly. Refusals preserve the whole
page and receipt. The physical buffer is loaded from the successful native
claim, while the metadata request retains its virtual stack base. Before
initialization the claimed frame's contents remain opaque; early failure
keeps all six user frames held without claiming uninitialized contents were zeroed. Native user entry takes the actual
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
disjoint roots: a readonly 80-byte version-2 physical request, the readonly
88-byte startup record and an initially zero 192-byte context. The startup record is
the original adjacent `load_reply`, `stack_request` and `stack_receipt`;
assembly does not reconstruct their metadata. HIA checks their entry, PHDR
and stack-layout agreement, the linked image bounds, both callback addresses,
syscall-stack extent, context geometry and the separate 256-byte IRQ-state
extent before any publication. It validates the IRQ-state address without
dereferencing that state.

The owner publishes the 32-byte GS descriptor followed by the complete
160-byte initial user frame at context offset 32. The existing SYSCALL
callback/stack words remain at offsets 0/8; IRQ callback/state use 16/24.
All fifteen general-register slots
start at zero; RIP and RSP come from the admitted records, with CS `0x43`,
SS `0x3b` and RFLAGS `0x202`. The caller checks the result before invoking
native GS setup, syscall setup and user entry. Inline GS/frame construction
has been removed from the assembly adapter.

Every ordinary refusal preserves all three roots. The physical values in the
request do not establish pointer provenance by themselves: final-image
binding must identify the actual readonly request, both executable callbacks,
stable startup records, separate stacks, IRQ state and mutable context. Publication remains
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
halts. Failed cleanup and attempted re-entry into a terminal process fail closed.
IRQ0 has the separate native service path below. Other installed interrupt
and exception entries cause a diagnosed permanent stop. The early CPU, NXE and mode-switch prerequisites remain
explicit platform assumptions. A user program may
remain in its own loop. The bounded init exit transition does not implement
process creation, parent notification, signals or process reaping.

## Native continuous IRQ0 service

The [native timer owners](native-disk-init-timer.md) start after successful GS
and SYSCALL setup, before native user entry. Kernel IF stays clear; the
initial user frame enables interrupts. Setup remaps the PIC to vectors 32/40,
unmasks only IRQ0 and arms a one-shot PIT with divisor 11,932. IDT vector 32
enters `native_disk_init_irq_user` directly, with hardware selecting the
dedicated IRQ stack through TSS.RSP0.

The native terminal captures all fifteen GPRs and the hardware return frame,
switches GS, calls `native_disk_init_timer_irq`, rechecks the original frame
and returns through native `SWAPGS`/`IRETQ`. The callback verifies PIC ISR 1,
copies all 160 frame bytes into its state, sends a specific IRQ0 EOI, verifies
ISR 0 and rearms the PIT. Its 256-byte state records full-width ticks and arms,
with `arms = ticks + 1`. It preserves the raw return frame and descriptor.
There is no runtime interrupt quota, test completion token or scheduling
decision. Service continues while the sole user process remains in its loop;
process exit or a diagnosed failure still leads to the permanent kernel stop.

The integrated scope is one BSP, user GS base zero, resident exclusive roots,
no nested IRQ/NMI, no concurrent callback and no FP/SIMD state. The historical
[53-object timer receipt](../validation/native-disk-init-timer-20261212.json) records
four PC/Q35 timer boots over 1 KiB and 4 KiB ext2: 308 syscall/return pairs,
1,447 actual CPL3 IRQ0 events and 35 additional IRQs between externally stopped,
resumed and stopped observations after the user workload had finished. Full
raw-frame, returned-register, GS, descriptor and separate last-SYSCALL state
comparisons remain distinct from counter observations. The same image also
passes the ordinary runtime, process and CPL3 exception regressions recorded
in that receipt; CR3 refusals use separately identified caller variants.
The later [PMM integration](native-disk-init-pmm.md#executed-evidence) repeats
actual IRQ/SYSCALL coexistence on its distinct 56-object image; the earlier
timer counts do not qualify that later image.
Dynamic counter-overflow and stale-timer-state refusals have not been exercised.

## Native stop reporting

`src/disk_init_stop_report.hepta` owns the fixed diagnostic strings, conversion
of both full-width `u64` values to sixteen lowercase hexadecimal digits, and
the output bytes on port `0xe9`. Its complete line preserves the existing
`disk-init stop phase=0x... status=0x...` format. The caller supplies the phase
and status; assembly retains exception transport, the decision to stop and the
terminal halt. The reporter does not deliver signals or recover from faults.

`make test-native-stop-report` checks the reporter independently, including
the complete output and its call contract. `make test-disk-init-stop-paths`
exercises actual exceptions in the default runtime. The retained historical
[50-object checkpoint](../validation/native-disk-init-stop-report-20261212/README.md)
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
CR3 reload, bounded PMM initialization, boot-lifetime user-stack allocation,
PIC masking, PIT setup/rearm, IRQ0 capture/service/return and
stop-message formatting/output are now HIA. The
complete kernel rewrite requires removing these implementation islands and
integrating general memory, process, filesystem, driver and Linux ABI
behavior. A usable disk-init build target does not close those broader gates.
