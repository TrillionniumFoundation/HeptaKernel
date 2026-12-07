# Native raw capture through actual file exec and reexec

An independent fixture now combines the qualified native raw SYSCALL terminal
with the existing native file publisher and a new Core HIA return-frame
constructor. Actual CPL3 programs execute a new file-backed ELF, continue
making syscalls, and execute alpha, beta and alpha again through the first
backing-bank reuse. The original raw-capture/file-exec refusal guard remains
unchanged. This fixture qualifies a new bounded composition; it does not
silently enable every existing raw-capture configuration for exec.

The single-exec workload also runs the published native F_SETFD/scalar and
single-call dup/close entries. Its live 9024-byte canonical state includes the
32-byte executable pin; those scalar and lifecycle entries receive their
existing 8992-byte prefix. Publication and final-state observations compare
all 9024 bytes. The separate F_DUPFD work uses its own owner and evidence;
this campaign does not claim that owner has been executed in this composition.
Full Linux acceptance remains **HOLD**.

## Why the original guard remains

The original native VFS callback returned the captured 160-byte stack frame
and changed only its RAX result. Successful file exec instead updates the
saved return RIP/RFLAGS and the user stack after the native publisher has
installed new mappings. Returning the old captured frame would resume an old
return address and stack. The original guard correctly rejects that unsupported
combination and is retained verbatim.

The new fixture is `tests/fixtures/vfs_native_file_exec_capture.inc.S`. Its
explicit profile requires native raw capture, native initial IRET and native
MSR setup, together with the file-exec workload. It rejects simultaneous use
of the separate full-user-return terminal. The builder changes the capture
include only in its isolated workspace. It records every exact original and
derived source byte and proves that preprocessing the original guarded file
with raw capture plus file exec still fails for the original stated reason.
No shared architecture source is edited for this integration.

The new callback leaves the original raw stack frame intact. It adapts the
capture into the existing 128-byte saved-register view, executes the native
owners and publisher, and supplies the actual result and selected user stack
to the new HIA constructor. The constructor writes a separate, stable,
16-byte-aligned BSS frame. The callback returns that frame's lower-half address
to the unchanged raw terminal. The terminal runs its existing post-callback
guards, restores the complete integer frame, executes SWAPGS and returns with
native IRET. There is no additional assembly privilege-return instruction.

## Constructor ABI and return coordinates

`src/x86_vfs_exec_return_frame.hepta` exports the ordinary three-view Core ABI.

| View | Exact bytes | Ownership and contents |
| --- | ---: | --- |
| Return request | 16 | Immutable full 64-bit result and actual selected user RSP |
| Saved registers | 128 | Existing named-register layout; read but never written by this constructor |
| Selected raw frame | 160 | Complete 15-GPR plus RIP/CS/RFLAGS/RSP/SS output |

The saved view retains the existing mutable-view ABI type so its byte-reader
helper can be reused unchanged. Its semantic contract is read-only; protected
host executions map the complete saved view read-only on every test case.
All three views must be live, disjoint and stable until the operation returns.

The constructor takes RIP and the corresponding RCX from saved offset 104,
and RFLAGS and the corresponding R11 from saved offset 112. RSP comes from
the request, rather than from the original incoming stack field. RAX is the
complete result bit pattern. The other twelve GPRs are copied from their named
saved fields. CS and SS are fixed to the qualified user selectors 0x43 and
0x3b. The output is the same 160-byte integer-frame order used by the raw
terminal's existing capture and restore contract.

RIP and RSP must be at least 4096 and below 2^47. Flags use the existing
0x250fd7 allowed mask and mandatory 0x202 bits. All admissions precede the first
output store. Wrong view lengths return status 1 without reading payload;
invalid geometry returns 4 and invalid flags return 5, with all views
unchanged. A valid construction returns zero and writes every output byte.
These are pointer-geometry and flag checks, not a proof that an arbitrary
address is mapped. Ordinary return coordinates come from the admitted real
capture. Successful exec coordinates come from the already admitted native
publisher and its actual new mapping.

For ordinary and failed-exec calls, the selected frame keeps the original
return RIP/RSP and every preserved register. Successful exec uses the
publisher's new entry and startup stack. This constructor does not select an
exec result or invent coordinates: the live publisher has already updated
saved RCX/R11 and the selected stack before the ABI transport reads them.
The existing bounded loader coordination remains explicit assembly.

The constructor contains four functions, 19 blocks and 163
operation/terminator lines, with 11,477 source bytes and 7,924 native text
bytes. Its three byte-reader/writer helpers are exactly bound to the existing
native VFS frame adapter, apart from private names. The compiler's existing
128-function, 1536-block, 8192-instruction and 1 MiB input bounds are unchanged.

## Native host qualification

The host executes 616 cases covering arbitrary full-width GPRs and results,
all individual flag bits, RIP/RSP boundaries and every view's short/long
shapes. The 601 correctly shaped cases also execute the separately compiled
original `x86_user_return_frame.hepta` constructor with an independently
assembled original request. Both native outputs must equal the independent
full-register model. Status numbers reflect the new compact interface, while
acceptance/refusal and unchanged/output bytes agree with the original contract.

A protected subprocess repeats all 616 cases at both exact start and end
page boundaries: 1232 calls with read-only saved input, read-only request and
read-only refused output. Three further shape calls give all views
inaccessible memory. Seven independently compiled semantic controls change
the user stack, RIP source, R10 source, result field, CS constant, allowed IOPL
bits or required IF bit. They must return normally and produce incorrect
status or bytes; crashes and compilation failures receive no detection credit.

Every subject is compiled twice with an empty PATH. Its complete native text
is bound to the executing shared object, with no undefined symbols. The
qualified ordinary compiler is used unchanged. The existing native raw
terminal and GS/setup objects keep their locked compiler profiles and exact
native text.

## Independent raw and publication records

The callback emits byte records, never expected input substituted for actual
capture. All raw captures, including the terminating exit syscall, have an
independent post-operation copy that must remain byte-identical.

| Record | Bytes | Observation |
| --- | ---: | --- |
| G | 24 | Actual initial GS setup status and both GS-base MSRs |
| A / O | 160 each | Original raw capture before and after the operation |
| H | 56 | Phase, real capture/callback stack addresses, live flags, both GS bases and descriptor stack top |
| B / V | 128 each | Saved named-register view before and after native dispatch |
| S / L | 112 each | Actual scalar/lifecycle phase, status and normalized result |
| X / P | 9024 each | Complete live canonical publication and exact publisher receipt |
| M | 12288 | All actual materialized code, data and startup-stack physical bytes |
| T | 56 | Actual CR3, live parent, selected directory/bank and three user leaves |
| C / R | 16 / 160 | Actual constructor request and complete selected frame |
| K | 32 | Selected-frame address, both post-operation GS bases and restored descriptor stack top |
| U | 176 | Actual CPL3 first-entry integer-frame snapshot, GS selector and marker |
| Z | 9024 | Complete final canonical state, including the executable pin |

The actual linked spans prove that the selected frame, GS descriptor, captured
stack, saved registers, constructor request, observer contexts, canonical
state, exec transaction/reply and page-table banks are separate. Every span is
within its admitted lower-half supervisor allocation. The original stack frame
remains above the callback stack for the complete synchronous operation. The
selected BSS frame remains live through the terminal's checks and restore.
This is a single-BSP, exclusive-owner contract, with no scheduling or nested
entry into these reservations.

The user snapshot executes at the first instruction of each new ELF, before
its original startup code. MOV/LEA and a balanced PUSHFQ/POP preserve the incoming
flags; the only scratch GPR, RAX, is saved and restored. All fifteen GPRs,
RIP, RSP, RFLAGS and selectors are captured into an otherwise unused region of
the mapped startup stack. The next actual SYSCALL exposes those user-written
bytes to the independent observer. The host compares them with the selected
frame and distinguishes the first witness of each exec generation from later
reads of the same snapshot. Repeated reads are not counted as additional
entries. The existing ordinary user register-preservation checks are retained.

### GS selector and GS base are different evidence

The CPL3 snapshot records the GS **selector**, not its hidden base. The base
contract is measured separately: initial setup and every callback's H and K
records read IA32_GS_BASE and IA32_KERNEL_GS_BASE. During the callback they must
be the exact owned descriptor address and zero, respectively, and the
descriptor's stack field must be the exact kernel stack top. The unchanged
native terminal performs the final SWAPGS. Real subsequent SYSCALL entries
again observe the saved user base as zero in IA32_KERNEL_GS_BASE. The exact
fault-control traces independently report CPL3 GS selector zero and base zero.
These observations cover the fixture's fixed user-GS-base-zero context. They
do not establish arbitrary TLS switching or infer a base from a selector.

## Actual PC/Q35 campaign

The final guest campaign has 20 positive executions and eight precise fault
controls, for **28 actual VM runs**.

| Workload | Cases | Calls per board per case | Successful native publications per run |
| --- | --- | ---: | ---: |
| F_SETFD plus single exec | Normal | 58 | 1 |
| F_SETFD plus single exec | Materialization, CAS and CLOEXEC-stage refusal followed by retry | 59 each | 1 |
| Alpha → beta → alpha | Normal | 66 | 3 |
| Alpha → beta → alpha | Second materialization/CAS refusal; third materialization/CAS/CLOEXEC refusal, each followed by retry | 69 each | 3 |

Positive runs contain **1292 raw captures**, **1272 selected-frame returns**
and 20 terminating exit calls. They include 44 actual native publications,
44 distinct new-image entry witnesses, 456 scalar-owner calls and 148
lifecycle-owner calls. The 694 subsequent snapshot observations include
repeated reads of those 44 entry witnesses. Every successful publication
checks all 9024 canonical bytes, the complete native receipt, all 12288 physical
bytes and the actual parent/leaf mappings. The repeated workload observes
bank A, bank B and bank A again, with the corresponding executable pin and
generation. Failed exec compares the complete previous canonical state,
user memory and mapping snapshot before continuing the old program.

The ordinary single-exec and reexec payloads are also executed as the exact
same ELF bytes by real Linux processes. The Linux witnesses complete their
own descriptor, cursor, CLOEXEC, executable-write-exclusion and final-file
checks. Synthetic publication-refusal injections are device controls and are
not relabeled as Linux results.

Four separately compiled HIA constructor controls each run on both boards.
They alter only one selected-frame word at a particular actual successful
publication; all preceding ordinary and failed calls remain unchanged.

| Control | Required observed consequence |
| --- | --- |
| Old stack after the first exec | CPL3 read #PF, error 4, CR2/RSP 0x602000 at the first original startup instruction after the witness |
| Unmapped RIP after the first exec | CPL3 instruction-fetch #PF, error 20, RIP/CR2 0x500000 with the correct published stack |
| Old stack after the second exec | CPL3 read #PF, error 4, CR2 0x602008/RSP 0x602000 at the child's first original stack read |
| Unmapped RIP after the third exec | CPL3 instruction-fetch #PF, error 20, RIP/CR2 0x500000 with the correct published stack |

Every control must first show the complete actual native publication and the
exact changed frame. QEMU's independent exception trace must then agree on
vector, error, CPL, RIP, RSP, CR2, RFLAGS, GS and all fifteen GPRs. A generic
failure marker, early exit or timeout cannot pass. These eight runs contain
332 additional raw captures/selected returns and 14 actual publications;
those observations are kept separate from positive execution.

## Fixture capacity, reproduction and limits

The parent reexec ELF embeds the child ELF. Adding the entry witness initially
made the parent 4000 bytes, exceeding the existing 3840-byte payload/argv bound.
That failure happened before a VM ran and is retained. The builder keeps the
bound unchanged. In the isolated reexec stimulus it uses equal-value 32-bit
immediate moves for RSI/RDX and a shorter zero-R10 instruction. Every affected
scenario argument is asserted to be an unsigned 32-bit value. The original
syscall helper still establishes the same 0x202 flags afterward, and raw
capture verifies the complete 64-bit register values. The ordinary parent is
3658 bytes; refusal/retry variants are 3790 bytes. No payload check or complete
GPR witness was removed to fit the profile.

With the pinned Core, kernel and capture compilers already qualified:

```sh
make test-vfs-exec-return-frame test-guest-native-raw-file-exec \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/syscall-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NATIVE_RAW_FILE_EXEC_HOST_OUTPUT=build/new-raw-exec-host \
  NATIVE_RAW_FILE_EXEC_GUEST_OUTPUT=build/new-raw-exec-guest
```

Output directories must be new. Retained original evidence is under
`validation/native-raw-file-exec-20261207/`. Development and final campaigns
repeat the same scope and are not additive coverage. The original guarded
raw profile, all previously qualified runtime sources and compiler locks stay
unchanged. Exact fixture derivations are explicit evidence, not production
source replacement hidden inside a test.

The bounded ELF/argv profile, eight FD/OFD slots, two inode names, private
physical banks and exclusive BSP ownership remain. The ordinary assembly
syscall selector and loader transport remain visible. This work does not add
an unbounded VFS, scheduler/process FD ownership, physical-frame reclamation,
SMP publication, task TLS migration, NMI/IRQ interleaving, general exec fault
recovery, signals or full Linux startup compatibility.
