# Versioned TLS timer callback and publication draft

This is source for the next 103-object candidate. It has not been assembled,
linked, called or booted. The existing 102-object coordinator remains a
separate candidate with its original nonzero-user-GS timer blocker. The
default boot assembly, original timer, released compilers and budgets stay
unchanged.

## Two exact source edits

`tools/disk_init_tls_timer_binding.py` starts with the exact generated
102-object TLS callback source. It changes request word 8 at
`user_context_request + 64` to `native_disk_init_tls_irq_callback`, and
places the new adapter after the original four-byte fatal halt loop.
The original syscall callback fragment is unchanged.

The 25,062-byte prefix SHA-256 is
`5aefec33b57046afe0e1384d01e1b40c215b33f48b95a101f9b69a5bbac3b1a9`.
The authored 25,719-byte result SHA-256 is
`0ba6ef07620c3eb1834d2590d3ed5a950cf49b92326da3308b431229bcdc6333`.
The adapter source is 650 bytes; its required machine code is 21 bytes.

| Offset | Exact operation | Obligation |
| --- | --- | --- |
| 0 | `sub rsp,8` | Align the native call; preserve RDI/RSI |
| 4 | RIP-relative `lea rdx,system_context` | Third scalar is the actual protected context |
| 11 | Direct rel32 call to new timer | One additional native call |
| 16 | `add rsp,8` | Restore only the alignment word |
| 20 | `ret` | Return the full provider RAX |

The binder checks all labels, complete bytes, the 21-byte symbol extent,
both ELF symbol tables, the unchanged halt loop and unique RX load. The
adapter is an explicit global `STT_NOTYPE` assembly label (ELF info 16).
Every native `STT_FUNC` export after the halt loop remains attributed to
exactly one of the 103 original compiled objects. The adapter is proved
separately from its complete bytes; it is not a fabricated 104th object. User data,
a supplied PID or an external result scalar cannot supply context authority.

## Original HIA descriptor publication

The original `native_disk_init_user_context` reads request byte 64 and
publishes that full word to descriptor byte 16 after its original admission
and empty-context checks. The original context coordinator and complete
u64 success guard still precede GS setup. Assembly does not write the live
GS descriptor.

The versioned boot-publication binder preserves its original function
except for the one target substitution. The timer-start binder retains
every instruction, operand and status guard; only its callback receipt
name changes. Both copied bodies are compared against the pinned original
source. The original module is never edited or monkeypatched.

All ten request words are bound in both images. Only word 8 selects a new
target. The descriptor publisher, coordinator, GS installer, MSR setup,
IRQ terminal, timer startup and old zero-GS timer all remain complete
original objects. The added timer is one raw kernel object, with one export,
no imports, no relocations and no fabricated typed metadata.

The image initially contains an empty descriptor. The bound
`request[64] -> descriptor[16]` relation is a contract through the original
provider and success guard, not a live hardware observation. The latter
requires subsequent normal guest qualification.

## Physical roots and inventory

The context remains `0x401000` with 122,880 bytes. Its protected owner is
1,024 bytes at offset 119,200; its process record is 32 bytes at offset
79,280. The new timer reads both. Timer state retains its 256-byte parent.
The descriptor retains its 192-byte context parent. The IRQ raw frame is
exactly `[irq_top - 160, irq_top)`.

The physical binder reuses the full callback root proof and checks all
intervals against the four original stacks, parent roots, load permissions
and initial bytes. Containment or zero memory does not register a current
task or establish hardware GS authority.

`compose_native_binding` retains the exact 102-object prefix receipt and
adds the complete new timer text to both ELF inventories. Only the new
result reports 103 objects. Duplicate exports, paths, overlaps, fabricated
metadata and changed original text are rejected.

The nested prefix receipt is a source/object/text-custody record. It is not
passed to the old whole-inventory syscall checker: that checker correctly
rejects an image with an unlisted additional native export. The independent
103-object syscall proof first checks the complete actual symbol and object
inventory, then applies the original seven-object TLS call attribution to
the exact preserved 102-row prefix. Both actual images stay unchanged.

## Interrupt and stack obligations

The IRQ maximum is `max(168, 184 + C)`, where C is measured over the
actual new provider and every reachable private function in the final
image. The 184-byte debt is the 160-byte frame, the original eight-byte
indirect-call return, eight-byte adapter alignment and eight-byte new
direct-call return. The adapter adds 16 bytes at the original callback
boundary. The fixed policy remains `3 * maximum + 4096 <= 262144`.

Original boot 65,536-byte, fault 16,384-byte and syscall 262,144-byte
proofs remain mandatory. Sequential peaks combine by maximum. Neither
the original timer's bound nor a standalone component bound replaces
the actual image calculation.

The settled owner premise requires original successful FMASK setup
(`0x47700`, including IF and DF), exact capture/callback/final user return
and every reachable native callee. The complete graph must exclude an
IF-enabling instruction or premature privileged return. A staged syscall
owner cannot simply be assumed invisible. Actual hardware setup, IRQ
delivery and user return still need ordinary valid guest evidence.

NMI, nested interrupts/faults, migration, SMP, a kernel path that enables
interrupts mid-call, arbitrary user selector writes and user FSGSBASE are
outside this bounded contract. Cached task numbers, epochs and selectors
do not confer general Linux scheduling or task-registry authority.

## Checkpoint scope

This checkpoint supplies the exact source adapter, versioned publication
checks, full-object composition helper, physical-root contract, and the
new complete syscall/IRQ/IF static observers described below. Standalone
dual compilation is authored separately. These new observers have not been
executed. The full 103-object coordinator, all original regression gates
and normal CPL3 timer/SET_GS guests remain required. No new fault, invalid-memory,
protected-page or executed altered-code probe is introduced.
`runtime_qualified`, nonzero-GS runtime qualification and
`default158_qualified` remain false.

## Complete syscall and IRQ observers

`tools/check_disk_init_tls_owner_syscall_stack.py` retains the complete
original syscall proof body through thirteen explicit source transformations,
recorded in its independent ABI. They change the actual inventory from
102 to 103, bind the extra raw object and new publication roots, prohibit
that IRQ-only object from entering any syscall path, include its input
receipt in before/after custody, and report the larger image accurately.
The original capture, three TLS calls, original bridge, observer, NONBLOCK
bracket, exit publisher, normal finisher, same-stack fail-stop and every
native function/debt/margin check are unchanged.

The observer reconstructs the adapted proof body from the pinned original
function and compares every byte against its own function. It calls the
original semantic TLS graph helper only after binding all 103 native
objects and passing the exact preserved 102-row subset. No original
function, policy, module, image or native export is monkeypatched.
The original `262144`, `224` and `3 * peak + 4096` values remain fixed.
The normal finisher still requires the original captured-frame reload into
RAX before the original stack restores and RET.

`tools/check_disk_init_tls_owner_irq_stack.py` requires that complete
103-object syscall proof, the full new publication/physical proof, and
every original raw object in both final ELF images. It measures C from
the actual new timer and all reachable private callees; the graph must
remain inside its one unchanged compiled object. It then uses the exact
6,441-byte original terminal stack-analysis function, without modifying
the original module. The new module explicitly resolves its sole
contractual indirect callback to the byte-bound adapter. The adapter
contributes 16 bytes at that callback boundary, yielding
`max(168, 184 + C)` on the same fixed IRQ stack.

## Conditional IF exclusion

The new IRQ observer re-analyzes every actual function in the complete
syscall proof with the original independent typed analyzer and all 103
native spans. It rejects an IF-restoring or enabling instruction, another
syscall/privilege transfer, a new stack handoff, or a newly reachable
timer. The callback, exit and fatal assembly interval is inspected too.

The complete original capture object is independently read and bound.
Its only privileged return must be its original final IRETQ, immediately
before the original terminal UD2; its only indirect call must be the
original callback transfer. The static proof retains the source-bound
FMASK value and the original setup success guard. It does not claim that
the setup actually ran or that no asynchronous event can occur.

Under the stated successful one-BSP setup and external exclusion
conditions, no maskable IRQ can observe the syscall owner's OPEN or
INFLIGHT phase; the normal return path requires the original settled
owner contract. NMI, further faults, migration, SMP, concurrent protected
root writes, arbitrary user selector changes and FSGSBASE remain excluded.
Neither this instruction scan nor a future normal guest run would itself
establish a general task registry, arbitrary Linux TLS behavior or
default syscall 158 acceptance.

## Source corrections retained in history

The earlier `ba093cce` checkpoint remains available. Source review found
that its global function-typed adapter would collide with the original
native-export inventory, and that a 102-row proof could not certify the
same image after adding a 103rd native export. This checkpoint uses the
explicit assembly-label kind and a complete independent 103-row proof.
No gate is weakened and no previous execution result is transferred:
both versions were source-only when these corrections were made.

## First complete static run and exact request repair

The first full 103-object run, c73812f4 / 49439467862, failed in the inherited
syscall physical observer after the original producer stages succeeded. The
old observer still required request word 8 to select the original zero-GS timer,
whereas the new image intentionally selected the exact owner-aware adapter.
This was an assertion failure, not a timeout. The complete original FAIL,
including skipped final readback steps, remains in
`validation/tls-owner-static-c73812f4-failure-20261215/`.

The independent 103 checker now defines `bind_owner_physical`. It reconstructs
and compares that complete function against the 3,516-byte original
`bind_physical` body, permitting exactly two source substitutions: its own
function name and the one timer target expression. The resulting body is
3,514 bytes. Every old root, extent, alignment, disjointness, four-stack
exclusion, exact 80-byte readonly request and original-constructor requirement
remains. No symbol table, original image, old module, or released lock is
modified to satisfy an old check.

The mandatory full publication proof independently binds the same adapter,
all original constructor/GS/timer operands and success guards, and all 103
native objects. Its complete request SHA must equal the independent physical
observer's request SHA. The adapter remains distinct from both old and new
timer provider functions, and the complete old timer object remains present.
The 103 prove-body adaptation record now explicitly selects this new physical
observer. The IRQ prerequisite pins are updated to this exact new checker;
its unchanged terminal and IF-closure logic and all fixed margins remain.

This repair is source-authored and text-checked only. It has no replacement
complete-image PASS or guest result. Original c738 failure is never reassigned
to the repair; normal runtime execution still requires a fresh complete
static result on the reviewed source.


### Review of other reused timer assumptions

The source review also followed every function in the 103 coordinator's
30-entry preserved-binding table. In the unchanged original runtime builder
(blob `eb8c9612cd4a60f5d5d0c110918b91e5b803e29d`), the only functions that
require this old callback target are `boot_policy_binding` and `timer_binding`.
Their only other call sites in that file are its original build and verify
entry points; the other 28 preserved binders do not call them transitively.
The 103 coordinator already selects the independently source-bound versions
for those two entries. Original build/verify remains applicable to the sealed
original runtime, not to a renamed or modified view of the new image.

| Reused boundary | Exact version handling |
| --- | --- |
| Original syscall physical request | New `bind_owner_physical`, with the complete old body and only request word 8 changed. |
| Boot-policy request, context constructor and GS reload | Existing independent `boot_policy_binding` binds all 80 request bytes, the original constructor arguments and guard, and the original GS arguments. |
| Timer startup | Existing independent `timer_start_binding` preserves the complete original startup transport and guard; the retained old timer export must still exist, while the recorded callback is the distinct adapter. |
| Context-start transport | The original binder binds the readonly request pointer and length 80, both output roots and the full status guard. It does not independently demand an old value for request word 8. |
| Fault descriptor request | The unchanged fault physical binder still binds all 266 words and IRQ vector 32 to `native_disk_init_irq_user`; this terminal is preserved and is separate from its selected callback. |
| Setup, capture, exit, completion and NONBLOCK roots | Their reused binders contain no additional old-timer request-word comparison. Their complete source and existing physical/transport checks remain required. |
| Original 102-object IRQ and syscall `prove` entry points | Neither is invoked on the 103-object image. Only explicitly source-bound helpers are reused inside the complete 103 observers. |

The canonical boot checker contains no timer/request callback selection. The
original 98 syscall checker (blob
`bb02215574ca6cbd37b790c82725841727a8763e`) has exactly one direct original
timer target occurrence, in the complete physical function adapted above.
These are source-call and literal-constraint findings. They do not predict the
result or duration of a replacement complete static run.

## Corrected run and complete transitive physical-root repair

The corrected source `ccd1f59a`, run 49451344882 / job 152225328460,
also failed step 18. Steps 19/20 were skipped and the complete artifact was
retained. The original failure and this new failure remain separate. The new
trace reached `wiring.physical_views` after the direct versioned physical
observer had completed; that shared helper still called the old 80-byte
request binder. The earlier review of direct timer-target comparisons had
missed this transitive call and the timer root helper's delegation to it.

The independent 103 syscall module now defines two additional fixed helpers:

- `bind_owner_callback_roots` reproduces the complete 4,401-byte original
  callback `physical_views` body. Four unique textual substitutions change
  its name, qualify the same original policy reader and NONBLOCK helper, and
  select the existing strict `bind_owner_physical`.
- `bind_owner_timer_roots` reproduces the complete 4,161-byte original timer
  `physical_views` body. Three unique substitutions change its name, qualify
  the same original symbol binder and select the fixed callback-root helper.

The policy pins both original whole modules and both complete old/new function
bodies, including exact substitutions. It also requires the original module
relationships (`wiring.legacy`, the predecessor, shared image binder and
timer prefix) to agree. No caller can supply an alternative checker; no old
module, symbol table or image is rewritten. Every original extent, permission,
stack exclusion, initially-zero byte check and output field is retained.

Both root calls in the syscall proof and the IRQ root call now take this
fixed route. Independent repeated callback/timer and IRQ/syscall observations
must match as complete dictionaries. The original 102 `prove` entry points
and the old shared `physical_views` entry points remain unchanged and are not
called on the new 103 image. Preserved 98-image verification continues using
its actual original images.

The complete 30-entry control-binding table was followed again, including
local helper calls. Only boot-policy and timer-start require versioned timer
publication targets; those existing replacements remain mandatory. Original
context-start only binds the 80-byte root and transport; original NONBLOCK,
setup, completion and fault/boot checks add no hidden old-timer request
comparison. The detailed source identities, function hashes, substitutions
and final-image call edges are retained in the accompanying repair review.

This is a source repair with static text reconstruction only. No new decoder,
compiler, gate, subject or guest has been run for it. The existing fixed stack
budgets, whole-object checks, complete mixed native gate and final rereads are
unchanged. Another complete workflow must actually pass before any normal TLS
guest qualification can use this successor.

## Third complete static failure and strict ELF initial-zero repair

The next complete source `e78209c921a60287c8f4548c0891d72ca0a34123`,
run 49461498574 / job 152259427426, failed step 18 at the original context
zero check in `bind_owner_timer_roots`; final steps 19 and 20 were skipped.
The reported error was `bound bytes outside .data`. The first c738 failure,
the second ccd1 failure and this third failure remain distinct failures.
The third run's original evidence is retained under
`validation/tls-owner-static-e78209c9-failure/`. This source candidate does
not replace any of those records with a successful result.

The fixed original boot source already declares `user_context` /
`gs_descriptor` (32-byte descriptor plus 160-byte frame) and `irq_state`
(256 bytes) inside `.bss,"aw",@nobits`. The original linker places that
complete section in `.bss (NOLOAD) :data`. The protected TLS owner remains
the same 1,024-byte subview at system-context offset 119,200 in `.data`.

| Fixed original input | Bytes | SHA-256 | Git blob |
| --- | ---: | --- | --- |
| arch/x86_64/disk_init_boot.S | 23753 | 3aa52eb3118ca783887151ac736ec84b472216861ae0dd0769bf259262393522 | 6624ab550e46b3db95960b7dcfda7b535c8352c4 |
| arch/x86_64/disk_init_boot.ld | 1253 | ee8ada7082b91ff73c91c83c1c2ccc93a85688b34459373251d24fbd4a024dd9 | 074e5ca10b8700afc4e05ca3fca7ed14a8da75dc |

The unchanged image binder still reads both complete original ELF64 and ELF32
files, compares their full native inventories and allocated sections, checks
their identical load maps, and binds every file-backed section to its actual
PT_LOAD bytes. It already requires two nonoverlapping identity-mapped loads
with flags 5 and 6. Those checks alone do not establish that NOBITS lies after
the file-backed prefix. The new helper adds that missing requirement.

`bss_initial_zero(image,address,size)` is a pure metadata predicate in the
new owner-syscall observer. It accepts only ELF32/ELF64 ET_EXEC descriptions,
exact integer fields, a positive nonwrapping target and a nonempty section
named `.bss` with type 8 and flags 3. The complete target must lie in that
section. The entire section must belong to one identity-mapped PT_LOAD with
exact flags 6 and valid file/memory extents. Both the entire section and the
target must lie in its interval from physical address plus file size through
physical address plus memory size. Any overlap of that complete section with
another load or an allocated file-backed section is refused. All integer
fields and interval ends remain bounded by the actual ELF address width.

This is an inference from [ELF gABI, Program Loading, section 7.2
PT_LOAD](https://gabi.xinuos.com/v42/elf/07-pheader.html): the memory suffix
beyond the file prefix is defined to start at zero. Section 7.5 explains that
NOBITS contributes memory without corresponding section file bytes; its type
alone does not prove placement in that suffix. Applying this rule here
requires the actual loader to implement that contract. The helper does not
read absent file bytes, create a substitute zero buffer, observe live memory,
verify loader compliance or prove that no intervening write occurred. Flags 6
describe the requested ELF load permissions; actual hardware mappings and
permissions remain separate runtime premises.

The timer-root adapter now has one additional unique textual substitution
covering only the adjacent descriptor and IRQ-state zero checks. Their
complete 192/256-byte requirements use the new predicate. The original
1,024-byte owner comparison against actual `.data` bytes remains unchanged
in both callback and timer observers. Every original root extent, alignment,
load permission, pairwise separation, four-stack exclusion and result field
also remains.

The syscall policy records the complete helper body identity, both original
boot/linker identities, the two exact target extents and the conditional
scope. Its loader reconstructs the entire original timer-root function using
the previous three substitutions plus this one exact substitution, then
compares the complete resulting body and hash. The original timer and callback
binding modules remain unchanged. The existing 13 proof-body, four callback
and two physical-binding substitutions are byte-for-byte unchanged.

The IRQ observer and its policy change only the mirrored prerequisite
identity of the new syscall observer. The terminal function, IF exclusion,
full 103-object inventory, two complete images, independent 31-entry mixed
gate, all four stack capacities and the original multiplier 3 plus 4,096-byte
reserve remain unchanged. No workflow or producer source changes here.

This checkpoint is authored source and hosted text reconstruction only.
The metadata boundary-case document is a design for later pure Python
verification, not an executed test. No new Python checker, compiler, decoder,
native gate, provider or guest has run for this repair. A fresh complete
103-object static workflow must pass before the normal TLS guest path can
receive any qualification. Initial zero is neither registration nor current
task authority.
