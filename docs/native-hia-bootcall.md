# Native HIA boot-call compiler profile

This separately versioned profile lets ordinary HIA coordination call five
existing privileged activation terminals by exact name and scalar signature.
It preserves the released compiler profiles and their locks. The compiler
qualification does not execute privileged code on the host or establish a
general mixed-profile native linker gate.

## Exact admission boundary

The payload profile is hepta.hia.program.bootcall.v1; its native compiler source
uses hepta.hia.bootcall-compiler.v1. Objects carry .hia.babi, magic HIABCW01 and
contract 6. They are distinct from ordinary .hia.abi, VM .hia.vabi, user-view
.hia.uabi and anonymous-init .hia.aabi objects.

| Exact privileged import | Parameters | Result | Effects | Mask |
| --- | --- | --- | --- | ---: |
| native_disk_init_idt_activate | u64 | u64 | privilege, read, trap | 26 |
| native_disk_init_tss_activate | u16 | u64 | privilege, trap | 24 |
| native_disk_init_cr3_reload | u64, u64, u64 | u64 | privilege, trap | 24 |
| native_disk_init_pic_mask_all | none | u64 | privilege | 16 |
| native_disk_init_stop_report | u64, u64 | u64 | privilege, trap | 24 |

These effects come from the complete existing terminal source declarations.
The IDT terminal reads the descriptor addressed by its scalar argument; the
other masks retain their existing kernel-profile declarations. Scalar addresses
remain privileged arguments whose provenance and lifetime require a runtime
proof. The profile does not derive addresses from borrowed views.

Import admission compares every name byte, arity, parameter type, result type
and complete effect mask. A known terminal with a missing or extra effect is
rejected. Unknown imports cannot declare privilege. Ordinary nonprivileged
imports retain the existing disjoint profile's type, effect and loan checks.
Effects must propagate through local helper calls to every caller.

The payload gets no raw x86 instruction, buffer.address, borrow.address or
view-to-integer cast. The five terminals keep their original bodies and the
existing kernel compiler. Calling a named terminal does not prove its hardware
preconditions, exclusive ownership or actual guest postconditions.

## Native compiler construction and preserved releases

Source authoring reuses the released VM-view overlay under a scoped
configuration, initially with an empty privileged allowlist. This new overlay
inserts its own five variable-arity checks and contract-6 metadata. It writes
new ordinary HIA compiler source; Python does not emit or patch machine code.
No existing overlay, opcode table, compiler lock or native prelink gate changes.

The compiler-only bridge has no boot-call payload mode and admits no privileged
import. The pinned kernel compiler creates that bridge, then the bridge
rebuilds itself once. Both executable byte strings must match. The bridge then
compiles the full new compiler source, followed by three native successors.
All four full native compiler executables must be byte identical, with every
native generation running under an empty PATH.

| Bound | Existing profiles | Boot-call profile |
| --- | ---: | ---: |
| Payload instructions | 8,192 | 8,192 |
| Ordinary compiler-source instructions | 10,000 | Unchanged |
| Released VM/user/anonymous-init compiler-source limits | 10,240 | Unchanged |
| New boot-call compiler-source instructions | Separate profile | 11,264 |
| Compiler functions | 192 | 192 |
| Compiler blocks | 2,048 | 2,048 |

The new-only instruction ceiling is checked against the actual authored source
and by exact-boundary acceptance/refusal programs. The private workspace layout
must equal the released disjoint compiler's layout; no workspace region or
payload capacity is enlarged.

The bootstrap preserves the exact bytes of all 16 previous root-level
toolchain locks and the released nested anonymous-init lock. It validates and
reproduces the released anonymous-init compiler before qualifying boot-call.
The new lock belongs at compatibility/hia-bootcall/toolchain-lock.json, outside
the old root-level lock glob. That file remains absent until a real native
candidate run produces it.

Candidate mode writes candidate-lock.json only beneath its output and reports
released:false. After review and retention of those exact measured bytes, a
released run must reproduce the same lock and all native executables. The
validate_compiler entry point requires released:true and rereads the source
closure, every compiler generation, qualification artifacts and lock.

## Qualification program

The probe borrows a 64-byte read-only request and a separate 64-byte mutable
receipt from one 192-byte state root. A second mutable destination receives an
ordinary copy-provider call. Both views of the state are literal disjoint
ranges, and both public roots retain their external guards.

Seven request words supply IDT address, selector, expected CR3, candidate CR3,
physical-width value, phase and status. The selector is explicitly narrowed to
u16. All five terminal returns are stored as complete u64 receipt words. The
CR3 call passes through a local HIA helper, exercising transitive privilege
effects. The ordinary copy call and all untouched state bytes are independently
checked.

Five arithmetic-only native HIA test doubles have the same scalar signatures
and effect declarations. Their bodies contain no x86 operation, address
extraction, buffer access or actual activation. Each folds high scalar bits into
observable low result bits, weights each argument position, and returns a value
with bits 63 and 32 set. This checks full-width argument order and return
transport without executing the original privileged bodies.

Four scalar vectors, crossed with six destination lengths, produce 24 native
probe calls and 120 admitted arithmetic-terminal calls. Six separately compiled
callers must return normally and disagree with the independent byte oracle:

- Swapped expected and candidate CR3 arguments.
- A selector narrowed to u8 before conversion to u16.
- An IDT result truncated to u32.
- A discarded PIC result.
- A shifted but still bounded and disjoint receipt view.
- A discarded complete return value.

Each changed caller compiles twice and retains the same declared ABI. Traps,
compiler refusal or guard corruption fail qualification rather than count as a
detected control. These six calls add 30 arithmetic-terminal calls and remain
separate from the 24 production probe calls. Complete saved state, destination
and guards are replayed without adding native-call credit.

The original five terminal sources are also compiled twice, publicly renamed
without changing native text, and linked to the unchanged caller and ordinary
provider. Every terminal's complete text and the caller's contract metadata are
bound to the resulting image. This image is never loaded on the host. Its
existence proves static custody only; it does not qualify activation, I/O,
address-space transitions or stopping a guest.

## Public-symbol adaptation custody

The first candidate's native compiler self-rebuild completed, but qualification
stopped before arithmetic transport at an incorrect section-name equality
assertion. A static readback of its retained objects showed that GNU objcopy
removed only the producer's empty, nonallocated `.rela.text` section. The
392-byte arithmetic IDT text remained identical. Section indices and string
tables were repacked; the public symbol retained its type, visibility, section,
value and size, with only `f0` renamed.

The observer permits that one measured representation change only when the
removed section is ELF64 RELA, has zero flags, address and length, alignment 8,
entry size 24, and points to the original `.symtab` and `.text`. No section
addition is accepted. Every relocation table in either object must remain empty.
All allocated or executable sections retain their complete bytes, size,
permissions and alignment. Common non-table sections retain their complete
payloads and semantic headers; links are compared by section name so legitimate
section-index renumbering does not conceal a changed target.

Both complete symbol tables are compared in record order, normalizing section
indices and that one public name. Symbol types, visibility, values, sizes,
binding and other names remain exact. String-table contents must contain exactly
the referenced names. The single public function must remain defined inside
the unchanged text, without undefined imports or extra ABI sections. Each
arithmetic and actual terminal records this complete adaptation receipt.

Twenty-two additional static corruption controls cover text endpoints,
permissions, alignment, type and address; public symbol value, size, type and
visibility; the local section symbol; stack-note permissions; string and section
names; and the removed relocation section's size, flags, target, symbol-table
link, entry size, alignment and type. Complete changed object pairs are saved,
reread and rejected again. These are byte-inspection controls: no altered object
is loaded or executed, and they add no native-call or guest credit. The six
separately compiled arithmetic transport controls retain their own counts.

The diagnostic evidence is
[run 49211943656](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49211943656).
Correcting this observer requires the complete compiler qualification to pass
again before a candidate lock can be frozen.

## Refusal and compatibility evidence

The campaign requires source refusal with exit code 2 and empty output for
wrong profiles, executable payloads, altered names, arities, parameter widths,
results and effects; missing transitive privilege; unadmitted VM/user/anonymous
terminals; raw privileged operations; address extraction; and the inherited
loan/refusal cases. Old compilers, including released anonymous-init, must
reject the new payload. Boot-call also rejects separate VM and anonymous-init
payload headers.

Effect-list permutations must emit identical objects. The existing ordinary
model, write, PMM, memory-claim, scalar and copy fixtures, including the old
identifier named privilege, must remain byte identical. Rebuilding the full
old disjoint compiler with the new compiler must reproduce its exact existing
executable. The released anonymous-init probe must match its frozen lock.

The structural contract observer rejects altered metadata headers, every
record's kind, arity, parameter slots, result, effects, symbol index, call count
and contract tag, plus relocation addends. Expected signatures are supplied
independently of the inspected object. All declared relocations must be direct
rel32 calls to the exact expected imports.

The unchanged ordinary native gate must still accept the ordinary provider and
reject both a boot-call object with privilege and a boot-call object containing
only ordinary operations. Host inspection never promotes .hia.babi records
into .hia.abi or grants mixed-profile admission.

## Evidence and remaining runtime work

The isolated native-hia-bootcall workflow reproduces all required released
producers, runs native self-rebuild and qualification, prints the exact generated
candidate lock between BOOTCALL_CANDIDATE_LOCK markers, and retains every
producer and qualification directory. All source, tool, object, compiled-control
and loaded arithmetic text identities are reread before PASS.

A successful candidate reports compiler qualification only. Actual privileged
terminal executions and guest executions remain zero. Runtime callers still
need exact source and scalar-root binding, original terminal object custody,
both final image encodings, complete boot-stack analysis, correct ordering and
refusal behavior, and real guest CPU/device observations. Linux-wide acceptance
remains HOLD.


## Observed candidate and released qualification on 2026-12-14

The [candidate run 49219850920](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49219850920) passed on source `5768e2bfc6681b09a4e6aac542827ce050b205f7` with released:false. After the measured lock was frozen, [run 49226887066](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49226887066) / [job 151441309406](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49226887066/job/151441309406) passed on source `29fdf8c705bc91ae326db4e6f7e66acd13775b38` with **released:true**. The latter job ran from 2026-12-14T07:11:59Z to 2026-12-14T07:14:53Z; every recorded step succeeded.

The released run reproduced compiler SHA-256 `312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d`, qualification SHA-256 `3569729cc20dec8cd71d75824832bca8d26a1b162efdd6299560385754e19db1`, and the exact 223,183-byte lock SHA-256 `107a106d9f117b52875fde8e2aa8920f1622d4d70ebe044e247b4c8750753c81`. Independent readback confirmed that the frozen repository file, the new generated transcript and original candidate transcript were byte-identical. The source closure contains 72 inputs.

This run recorded 24 original arithmetic probe entries with 120 arithmetic-terminal calls, six compiled normal-return controls with 30 arithmetic-terminal calls, 152 source refusals, 16 capacity cases with eight refusals, 73 static metadata controls and 22 static symbol-adaptation controls. Saved-root replay added no calls. Eight old-profile objects and 17 previous lock byte strings were retained. Counts are per run; repeated candidate/released executions are not accumulated as additional distinct coverage.

The complete released log, lock comparison, observed counts, run/job metadata and artifact identity are in [validation/hia-bootcall-released-20261214](../validation/hia-bootcall-released-20261214/README.md). Artifact 16726076348 contains 26880250 bytes and reports SHA-256 `af8ea350520c699af67696461d1c4f95f438a6f69e7c0bff80b639ee51d75d4c`.

The original five privileged terminals remain statically bound without host loading. Actual privileged-terminal calls and guest executions remain zero. Runtime qualification, CPU/device and complete stack obligations, physical ownership, a unified mixed-profile gate and full Linux acceptance remain unqualified/HOLD. This evidence update leaves the frozen compiler lock unchanged and adds no native execution.
