# Versioned timer admission from the protected TLS owner

This is a source-only candidate for the concrete nonzero-user-GS blocker in
the separate TLS callback image. The original timer source, compiled object,
export, compiler profiles and stack policies remain unchanged. The new
source is `src/disk_init_tls_timer_irq.hepta`; its scalar `f0` export is
to be renamed to `native_disk_init_tls_timer_irq` by the same whole-object
symbol-only process used by the original kernel providers.

No compiler, native function, privileged subject or guest has been executed
for this source. The existing original timer and standalone SET qualifications
are not results for this provider.

## Interface and authority

The existing released `hepta.hia.program.kernel-tlb.v1` profile already
supports all operations needed here. The new function takes three full-width
scalar arguments: the actual captured IRQ frame, the original timer state
and the fixed protected system-context address. It returns the original
timer status as a full `u64`, has effect mask 30, and has no imports. It
does not add an opcode, a compiler mode or fabricated typed metadata.

The context argument must equal `0x401000`, the existing 122,880-byte
system context. The source also checks that this complete interval is
disjoint from the original timer state, GS descriptor and the IRQ/syscall
stacks admitted by the original geometry functions. Equality to a numerical
address is not ownership evidence. A future exact-image binder must bind
this argument to the actual `system_context` symbol, supervisor mapping,
complete physical root and all four stack exclusions. No user-provided PID,
return code or timer diagnostic is accepted as authority.

The protected TLS owner is the existing 1,024-byte interval at context
offset 119,200. Its registration and completion remain owned by
`src/disk_init_tls_dispatch.hepta`, Git blob
`a6098c078db3784d66e79d28b3f6c6e560846dae`.
The ABI records its exact complete source identity; this document does not
assign the timer a second registration mechanism. The process record is
the original 32-byte interval at offset 79,280. The new provider reads both
intervals and never writes either one.

## Admission before timer service

All original flag, address, GS-descriptor and timer-state gates remain
required. Actual active GS must be the admitted original descriptor.
The new provider reads the complete inactive user GS value from MSR
`0xc0000102`; it does not transiently replace it with zero or write a GS
MSR. It then uses one of two explicit owner states.

| Owner state | Required evidence before service |
| --- | --- |
| Before first legal callback | Entire owner 1,024 bytes and process 32 bytes are zero; actual inactive user GS remains zero |
| Registered singleton | Exact owner magic/version, ACTIVE lifecycle, fixed boot slot/incarnation/image 1, no delegated invocation, a settled invocation boundary, expected active GS equal to the actual descriptor, and full 64-bit inactive user GS equal to the protected cache at owner offset 120 |

A settled registered boundary is either serial/phase/consumed all zero,
or a positive serial with phase CONSUMED and the same consumed serial.
Cached selectors must fit their existing 16-bit representation. The
original process record must remain entirely zero in either case.
A DEAD, FAILED, OPEN, INFLIGHT or still-delegated owner is not admitted by
this bounded interface. The timer cannot initialize a cold owner, consume
a pending plan, clear a delegation or revive an exited task.

These checks reuse the already established singleton identity. They do not
create a general task registry, allocation generation, scheduler or exec
transition. The timer state's word 80 is only a diagnostic observation;
it never becomes the authority for later admission.

## Why an intermediate syscall state is not assumed invisible

Refusing OPEN or INFLIGHT states would be wrong if a legal timer interrupt
could observe them. This candidate therefore requires an explicit
interrupt-visibility proof before its runtime admission can be qualified.

The pinned original syscall setup source, Git blob
`e2585e67a337aadc19ab883e9f3deaf903cf62ed`, writes IA32_FMASK with
292,608 (`0x47700`). This includes both IF and DF. The original syscall
capture first exchanges to the trusted kernel GS and owned syscall stack;
the reviewed callback completes or stops before the original final IRETQ.
The original IRQ terminal only admits a CPL3 frame with CS `0x43`,
SS `0x3b` and the required user flags. Its actual kernel entry also
checks IF clear.

Those source facts are prerequisites, not an executed interrupt proof.
The full resulting image must bind the original successful MSR setup and
inspect every reachable callback/native path to exclude STI, POPF and an
early IRET/SYSRET before the original final capture return. All original
objects, privileged operations and direct calls must remain completely
bound. The actual normal guest must demonstrate the admitted setup/return
path. A pending IRQ while IF is clear is not taken as evidence of a kernel
callback invocation.

Under that complete existing one-BSP contract, a maskable IRQ is taken on
the user side of the syscall boundary: either before its entry or after
the callback and owner completion. NMI, nested interrupts/faults,
migration, concurrent writers and a future kernel path that re-enables IF
are outside this contract. This source must not be used to reject a
legitimate intermediate-state interrupt in a different execution model.
If kernel interrupts are opened, a new committed-versus-staged owner
protocol is needed; deleting a phase check is not a qualification.

## Original service behavior retained

The new private service function contains the original nine service
blocks byte-for-byte: state validation, capacity, PIC masks, ISR selection,
raw-frame capture, EOI/readback, PIT rearm and the original refusal blocks.
All five original helpers are also copied byte-for-byte: `load64`,
`store64`, `geometry`, `descriptor_valid` and `capture_raw`.
Their individual byte counts and SHA-256 values are in the ABI.

The change therefore preserves the existing version/divisor, ticks/arms
relationship, overflow refusal, PIC ownership, exact IRQ0 ISR and specific
EOI checks. It retains the original 160-byte raw-frame snapshot and full
64-bit diagnostic user-GS observation. Hardware failures may retain the
original partial diagnostic writes; rollback is not claimed. The live
frame, GS descriptor, process record and TLS owner remain unchanged.

The separate original `native_disk_init_timer_irq` object still retains
its zero-user-GS rule. It is not rewritten, edited in memory, bypassed by
temporarily clearing GS, or given a weaker verifier.

## Required callback transport and stack accounting

The original IRQ terminal has a two-scalar callback ABI. The proposed new
ordinary assembly adapter will preserve RDI/RSI, align its stack by eight
bytes, load the actual protected `system_context` symbol into RDX, call
the new three-scalar provider, restore the alignment word and return its
full result. This is an expected 21-byte transport, not yet an assembled
or linked result.

The existing `user_context_request` word 8 and protected descriptor
word 2 must resolve to that exact adapter. Original context preparation,
timer start, original interrupt entry and all untouched providers must be
retained in the full inventory. Their previous binders pin the old callback
target, so a versioned replacement must prove the new publication and all
remaining original operands/guards; a target compare cannot simply be
removed. The default boot assembly is unchanged by this source checkpoint.

The complete normal IRQ peak becomes:

```text
160 captured bytes
+ 8 original terminal-to-adapter return
+ 8 adapter alignment
+ 8 adapter-to-new-native return
+ C actual complete new provider graph
= 184 + C
```

The separate flags-sampling peak remains 168 bytes. The measured native
graph and exact adapter must be combined by maximum, then checked with
the unchanged three-times bound plus 4,096 reserve against the original
262,144-byte IRQ stack. The original timer's bound and a standalone
provider bound cannot substitute for this actual image calculation.

## Qualification still required

The source contains 11 functions, 39 blocks and 44 declared local calls.
A source-text check reconciled function/block arguments, local effect
propagation, call targets and block reachability. It is not a compiler or
native execution.

Still required are two strict original-compiler builds, complete raw object
and linked text custody, exact callback publication and physical root
proofs, all four whole-image stack gates, the existing runtime regression
matrix and ordinary valid CPL3 timer/SET_GS guest cases. No new fault,
invalid-memory, protected-page or executed changed-machine-code probe is
part of this work. The 102-object image's nonzero-GS blocker stays OPEN
until that new integration has actual evidence. Runtime, default158 and
general Linux acceptance remain HOLD.


## Standalone compiler and stack interface

The compile-only builder is
`tests/disk_init_tls_timer_build_support.py`. It requires the existing
released kernel-tlb compiler directory through `--kernel-compiler-dir`
and a new `--output` directory. Its separate `--verify-only report.json`
mode rereads all evidence without compiling or calling the provider.
The authored interface is:

`build(output, *, kernel_compiler_dir)` and `verify(report_or_path)`.

A successful future build must report `COMPILED`, never guest or runtime
qualification. It must reproduce two identical empty-PATH compiler
outputs, preserve the original raw object, rename only public `f0`, and
bind the entire original text through a sealed single-object shared link.
The image is never loaded with a host dynamic loader. There are no typed
ABI records and no ordinary or mixed prelink-gate claim.

The symbol adaptation observer is copied from the released bootcall
qualification's complete observer, with only its function name, the fixed
new export equality and an equivalent local ELF parser reference changed.
The builder checks that transformation against the complete original
source and helper hashes. It retains every allocated/executable section,
non-string payload, symbol value/size and empty relocation constraint.
The only permitted removal remains GNU objcopy's exact empty,
nonallocated `.rela.text` section. This is not text-only admission.

The unchanged canonical boot-stack Analyzer evaluates the complete
new object's reachable direct-call graph. For this standalone native
entry, the calculation is `3 * (8 + C) + 4096 <= 65536`.
It binds the exact decoder, full decoded instruction inventory, guard
sites, function graph, original checker and policy; no guessed or reused
original-timer C is accepted. The separate enclosing IRQ debt remains
`184 + C` and is not qualified by this standalone result.

The report retains and rereads the full deterministic Python/source/ABI
closure, all fourteen preserved source fragments, compiler qualification,
tool identities, two compiler stdout files, command records, original
and renamed objects, linked image, decoded inventory and exact artifact
set. Source-stage ABI counts remain source facts, while any later measured
compile/stack result belongs to its actual source revision and retained
report. This builder checkpoint itself has executed zero compilers,
provider calls, images or guests.
