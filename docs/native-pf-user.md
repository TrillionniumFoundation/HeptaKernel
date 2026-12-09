# Native CPL3 page-fault capture and bounded demand-zero recovery

This independent x86-64 slice connects a real CPL3 `#PF` directly to native
HIA capture, a HIA callback that publishes a previously absent page, and native
integer-register return to the same faulting instruction. The entry and its
compiler have their own lock. Existing Core, kernel, RF, user-frame and syscall
profiles keep their original contracts and bytes.

**Evidence state:** PFE02 now completes the full PC/Q35 campaign: 30 normal/refusal
checks pass and all 16 compiled-defect runs are detected. Every run records the
four-level page walk, original faulting instruction bytes and CPUID physical
address width. The two reserved-PTE experiments remain explicit architectural
failures, with error 12 instead of 13 and **zero qualification credit**. Their
page walks and the exact emulator source now identify the missing P bit in QEMU's
reserved-fault path. The production HIA entry, callback and compiler overlay are
unchanged. New evidence is under
`validation/native-pf-user-pagewalk-20261207/`; all original PFE01 failures and the
earlier single-PC PFE02 run remain in `validation/native-pf-user-20261207/`.

The VM experiment owns two reserved physical pages. It is a bounded demand-zero
qualification, with actual user read/write retries. It is not a general Linux
pager, allocator, signal path, task dispatcher or proof of full Linux acceptance.
The shared architecture entry points remain outside this independent slice.

The [live paging-mode guard](native-anon-paging-mode.md) now additionally binds
both this callback and its inherited publisher to CR0.PE/PG/WP,
CR4.PAE with LA57/PCIDE clear, and EFER.LME/LMA/NXE. The callback refuses an
unsupported mode before reading its descriptor or preparing any reserved page.
An actual-CPL3 WP-off fault on PC/Q35 checks unchanged complete callback state,
records, selected frame, leaf tables and physical pool. This is an additional
bounded admission check; existing compiler locks and the historical PFE02
evidence retain their original identities.

## Direct native entry

`src/x86_native_pf_user.hepta` uses the new
`hepta.hia.program.pf-user.v1` profile and the terminal
`x86.pf.dispatch_user`. Its only export is a no-argument, no-result raw entry,
with exact `privilege,read,write,trap` effects and a final `trap user` marker.
The separately bootstrapped compiler emits the actual instructions. GNU-as
supplies an independent mnemonic oracle during qualification; those assembler
bytes do not supply the compiler's implementation.

The fixture's IDT vector 14 points directly to the native export at its linked
high alias. The hardware selects TSS RSP0 and pushes its error code and return
frame. Native code saves all fifteen integer registers, reads CR2 into a saved
scratch register, pushes that CR2 value, and clears live DF before calling HIA.
The compiler guard checks the complete raw extent before reading its fields.

| Raw byte offset | Contents |
| --- | --- |
| 0 | Captured CR2 |
| 8–120 | R15, R14, R13, R12, R11, R10, R9, R8, RBP, RDI, RSI, RDX, RCX, RBX, RAX |
| 128 | Hardware page-fault error code |
| 136 | Hardware saved RIP |
| 144 | Hardware saved CS |
| 152 | Hardware saved RFLAGS |
| 160 | Hardware saved RSP |
| 168 | Hardware saved SS |

The raw object is 176 bytes, aligned to 16 bytes. Its address and final byte must
be in the lower canonical half. The fixed caller is CS `0x18`, SS zero, with IF
clear. The saved user selectors are CS `0x43` and SS `0x3b`; user RIP/RSP must be
nonzero and lower canonical. A saved user stack may be unaligned or currently
unmapped. The successful experiment deliberately exercises both cases.

Incoming errors may contain only P, W/R, U/S and I/D, with U/S required. Reserved
page-table violations and other error extensions are refused. The raw CR2 value
must be lower canonical. This is not a generic kernel-origin fault entry.

Only after this admission does native `SWAPGS` exchange the active user GS with
the trusted KGS descriptor. The descriptor is checked for nonzero/aligned lower
canonical geometry, including its final byte; its callback pointer is checked
for nonzero lower canonical geometry. Native code passes the raw pointer to that
HIA callback. The returned pointer selects a separate, aligned 160-byte frame:
the fifteen GPRs followed by RIP, CS, RFLAGS, RSP and SS. Native post-callback
guards validate that entire frame and the current caller state, then native
code restores GPRs, executes `SWAPGS`, and executes `IRETQ`.

### RF, IF and DF evidence

The allowed user flag mask, `0x250fd7`, and returned-frame required bits,
`0x202`, match the existing user-frame contract. They retain the permitted
arithmetic flags, IF, DF, RF, AC and ID while excluding IOPL, NT, VM, TF and
reserved bits. The incoming hardware fault frame additionally requires RF,
giving the required mask `0x10202`. Neither the capture nor return lowering
clears a saved RF or DF bit. Live IF must be clear; live DF is cleared after the
original register/frame capture.

The evidence distinguishes three observations: the real hardware fault frame
contains RF; the independently selected return frame retains it byte for byte;
the returned frame is bound to the qualified native `IRETQ` instruction. The
user's `PUSHFQ` observations check its visible flags, including IF and DF.
`PUSHFQ` clears RF and VM in the image it stores, so those observations do not
directly measure RF at the instant of return. A later `#UD` sets RF for its own
fault frame and is also not a measurement of that return instant. No DR7 or
instruction-breakpoint experiment is claimed here.

These architectural distinctions follow the [Intel 64 and IA-32 Software
Developer's Manual](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf),
the sections on the 64-bit interrupt stack, `#PF`, fault-class RF handling and
`PUSHFQ`.

### Entry preconditions

The hardware-selected stack must already be mapped, exclusively owned and large
enough for capture and the bounded callback. The first fifteen PUSH operations
precede the CR2 read. A fault in one of those stores could overwrite CR2 before
it is saved; the later guards do not retroactively establish stack safety.
The TSS, gate, supervisor mappings and trusted KGS descriptor must already be
installed. The qualified topology has one BSP and no nested faults, NMI,
concurrent callback, stack migration or concurrent mapping owner.

The generic raw terminal has a scalar pointer ABI. Its trusted callback must
treat raw176 as read-only and return a separate owned frame. It does not use MMU
write protection to make arbitrary callbacks incapable of writing that stack.
The concrete callback below checks disjoint resources before any writes, only
reads the raw pointer, and retains complete before/after raw snapshots. Those
snapshots and the final live stack are independently compared with the CPU trace.

## Bounded native VM callback

`src/x86_pf_demand_zero.hepta` is a kernel-profile HIA callback, authored by
`tools/author_pf_demand_zero.py`. It contains the complete original
`src/x86_guest_anon_publish.hepta` function bodies with only a declared function
name mapping. Qualification checks that exact inheritance. No Python or C
function handles a guest page fault or supplies a page table result.

The descriptor occupies one page and names the fixed capture stack, an independent
160-byte selected frame, an observation arena and six page-table pages. Native
admission validates every extent and all pairwise disjointness before writing
state, logs, selected storage or inactive tables. All these resources are below
4 MiB, separate from the two reserved physical frames at `0x400000` and
`0x401000`. The fixture independently checks actual linked spans, including user
pages, observers and all stacks. Their mappings and exclusive ownership remain
explicit boot preconditions.

The first permitted fault is an actual nonpresent user read, error 4, at
`0x40000080`. The second is an actual nonpresent user write, error 6, at
`0x40001080`. Both must have the expected linked user RIP and original user RSP.
The callback checks the full current 512-entry PT: only already committed pool
frames may occupy the first slots, with exact user/RW/NX flags and permitted
hardware A/D bits; every other slot must be zero. This binds the transition to
the two-page owner, rather than treating an arbitrary present mapping as owned.

For each admitted fault it performs these native operations:

1. Clear every byte of the reserved physical page, which begins with a nonzero
   pattern in the fixture, and retain the complete resulting page snapshot.
2. Copy the full current PT to its distinct inactive PT and add the exact new
   user/RW/NX mapping.
3. Copy the original GPRs and five hardware return words into the independent
   selected frame, omitting CR2 and the error code. RIP remains unchanged.
4. Call the original native VM publisher. It checks the actual CR3, EFER,
   parent links, distinct page geometry and full old/new leaf tables, performs
   its atomic PDE compare-exchange, and reloads the same CR3.
5. Commit the bounded page count and active/spare pointers, record the complete
   raw frame again, and return the selected pointer to the native terminal.

The user really retries the same load/store. Its next instructions save every
returned integer register, stack and visible flags before using scratch
registers. It also accesses its real GS page. A later independent fault repeats
the complete path, checking that the first return restored GS ownership.

Two committed pages exhaust this callback. A third actual nonpresent access is
refused without another live mapping. A present user write-protection fault is
refused without clearing or granting the page. Unexpected existing table
ownership is also refused. These refusals return no frame; the native terminal
stops at its exact post-frame-null guard. They do not implement Linux SIGSEGV,
SIGBUS, OOM or a general fault-disposition ABI.

Raw/frame mismatch, exhausted resource and wrong ownership refusals precede
physical clearing and table staging. If the original publisher itself refuses,
the live mapping remains unchanged, while already prepared inactive table and
reserved-frame contents are staging artifacts. There is no general transactional
rollback or SMP claim.

## Qualification evidence

The complete PFE02 campaign runs on PC and Q35 with the pinned QEMU executable. The
observer records the complete raw176 frame, complete descriptor state, every
callback record, both complete PTs, both complete physical frames, selected160,
user observations and guards. Each callback record contains both raw snapshots,
the selected frame, the complete old PT, candidate PT and zero page. Hardware
fault events and complete integer frames are joined to an independent QEMU trace.
The checker compares these complete extents, including unused observation bytes.

The qualified cases cover both actual errors 4/6, nonzero user DF and arithmetic
flags, unmapped and unaligned user stacks, explicit selected-register return,
two-page exhaustion, a real error-7 protection fault, unexpected ownership,
selected/capture alias refusal, trap-gate IF refusal, null descriptor/callback,
and invalid selected pointer, CS and IOPL flags. Every refusal binds the exact
native guard RIP, vector, error, CPL and hardware frame. A generic exception,
killed VM or deadline cannot substitute for that evidence.

Compiler-source controls alter the native CR2 source, error-code offset,
capture/restore order, CLD, RF admission, return SWAPGS and IRET. They build
separate incorrect compilers through the qualified native producer; neither the
released compiler nor a compiled guest is byte-patched. The unchanged observer
must first reject each control, then a specific hardware expectation must bind
the actual defect. The one-fault GS probe deliberately stops before a subsequent
GS access, allowing the missing-return-SWAPGS control to finish and expose the
actual reversed GS/KGS MSRs without relying on a timeout or recursive fault.

### Retained reserved-bit discrepancy

The original development campaign's reserved-PTE cases expected error 13 for a
present user read with a reserved physical-address bit. The pinned QEMU emitted
error 12 on both boards: U/S and RSVD set with P clear. Intel's documented
RSVD-implies-P rule requires 13 for this access. The native entry captured the
actual 12 and refused it, but that does not qualify architectural error delivery.
The PFE01 failures retain raw CR2/error, actual CR3, complete leaf tables and
the CPU trace. The completed PFE02 campaign adds observations of all four paging
levels, the final PTE address, instruction bytes and CPUID physical-address width.
On both boards, the actual CR2 is `0x40000080`; CR3 is `0x10b000`; the three upper
entries are `0x10c027`, `0x10e027` and `0x10f027`. The PTE at `0x10f000` is
`0x8008000000400007`: it is present, user accessible and writable, but sets physical
address bit 51 while CPUID reports MAXPHYADDR 40. The actual user instruction is
the absolute-address read `48 8b 04 25 80 00 00 40`. Its raw capture and the independent
QEMU trace both contain error 12. The native entry refuses at its exact
`pre-error-allowed` guard before calling the VM callback; it does not alter the
PTE, physical page or publication state.

The [official QEMU v10.0.13 source](https://github.com/qemu/qemu/blob/v10.0.13/target/i386/tcg/system/excp_helper.c)
explains this result. `mmu_translate` derives reserved address bits from
`phys_bits`, checks P before the leaf's reserved bits, then jumps to
`do_fault_rsvd`. That label initializes the error to `PG_ERROR_RSVD_MASK` alone;
`do_fault_cont` adds `PG_ERROR_U_MASK` for the user read, yielding `8 | 4 = 12`.
The path never adds `PG_ERROR_P_MASK`. This conflicts with the architectural
reserved-bit rule in [Intel SDM Volume 3A, section 4.7](https://cdrdv2-public.intel.com/782157/325384-sdm-vol-3abcd.pdf),
which requires the expected result `8 | 4 | 1 = 13` for this read.

The same file in Debian's exact `1:10.0.13+ds-0+deb13u1` source archive matches the
official tag byte-for-byte; none of that source package's patches references this
file. The executed QEMU ELF still matches the original pinned
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` digest.
The retained source/custody report binds those inputs and the observed page walks.
This is source-level attribution of the observed emulator defect; no patched
emulator or physical CPU is qualified by this campaign.

Both original failures and their PFE01/PFE02 repeats remain explicit FAIL records,
with no qualified refusal or VM-pass credit. The component report separately sets
`reserved_pte_architecture_status` to `FAIL` while recording the bounded normal
and compiled-control campaign. The production error mask and the original error-13
architectural oracle are unchanged. The original runtime's architectural result
remains FAIL. A [separately locked corrected-runtime campaign](native-pf-rsvd-runtime.md)
now satisfies the unchanged error-13 oracle on both boards, alongside the normal
and compiled-control cases. Its success belongs to that explicit external
runtime profile; physical-hardware qualification remains open.

## Reproduction

Use a clean pinned Hepta checkout and fresh output directories:

```sh
make bootstrap-hia-pf-user \
  HEPTA_PF_USER_UPSTREAM_ROOT=/absolute/path/to/pinned-Hepta \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_PF_USER_COMPILER_DIR=build/pf-user-compiler-new

make test-native-pf-user \
  HEPTA_PF_USER_UPSTREAM_ROOT=/absolute/path/to/pinned-Hepta \
  HEPTA_PF_USER_COMPILER_DIR=build/pf-user-compiler-new \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/absolute/path/to/user-frame-compiler \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_PF_USER_OUTPUT=build/native-pf-user-new
```

The independent Make fragment is `tools/pf_user.mk`. Bootstrap retains three
native generations, two empty-PATH rebuilds, exact compiler/object identities,
malformed-profile refusals and independent instruction comparison. The guest
campaign snapshots and rereads all loaded source dependencies and executable
identities. Filtering by board/case or skipping controls is a development option
and is not a complete qualification receipt.
