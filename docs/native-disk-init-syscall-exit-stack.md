# Current CPL3 syscall-exit stack proof (v3)

This is a separate proof of the existing 262144-byte syscall reservation for
the current single-BSP terminal-exit path. It leaves the boot and IST1 fault
checkers, their policies, every compiler lock, and every stack extent unchanged.
No privileged function or changed image is executed by this checker.

Numeric native bounds and a PASS receipt require an actual build and this exact
checker. The discussion and control counts below are an authored specification.

## Deriving the entry debt

The 224-byte callback checkpoint is derived from actual instructions rather
than supplied as an assumed fixture value.

Legacy SYSCALL saves its return address and flags in RCX and R11 and applies
IA32_FMASK; it does not build a hardware stack frame. SWAPGS exchanges the GS
base with IA32_KERNEL_GS_BASE. The architecture sources are Intel revision 090:
[SYSCALL, combined PDF page 1983](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1983)
and [SWAPGS, page 1981](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1981).
FRED and CET shadow-stack transitions are outside this proof.

The entry checker binds the unchanged complete capture text from the released
capture lock, then consumes the actual instructions without gaps.

| Actual operation | Stack effect |
| --- | ---: |
| SWAPGS, then first memory operation XCHG RSP,GS:8 | Select admitted kernel top |
| Five synthetic frame pushes | 40 bytes |
| Fifteen GPR pushes in the original order | 120 bytes |
| Frame-guard PUSHF/POP RDX | 8 temporary bytes, fully restored |
| AND RSP,-16 after the bound 160-byte frame | Zero additional bytes |
| GS-descriptor-resolved indirect callback CALL | 8-byte return address |
| Callback saves RBX, RBP, R12, R13, R14, R15 | 48 bytes |
| Callback SUB RSP,8 | 8 bytes |

Thus the actual capture is 160 bytes, callback entry debt is 168 bytes, and its
actual prologue raises the debt to 224 bytes. The 21 pre-callback guards must
be exact conditional skips over one UD2. Changed registers, memory slots,
targets, instruction gaps or other stack mutations are refused.

The captured-frame argument comes from the actual RSP after the 20 pushes.
The descriptor dispatch must restore the stack slot, read the callback slot,
and call that callback through RAX. This single bound architectural indirect
call does not relax the unchanged Analyzer's refusal of indirect native calls.

## Ownership and activation

Both ELF containers must retain identical actual allocated bytes and PT_LOAD
maps. The checker verifies every resident root against actual symbols and
loads, the aligned 262144-byte syscall stack, and the original context request
that names its callback and stack. The original GS descriptor, captured-frame slot and runtime observation root
are disjoint from all four active stacks.

Exact assembly transport binds the original GS installer and syscall-MSR
setup: descriptor, callback, stack top, GDT, capture high-alias address, original
MSR snapshots and full-width refusal guards. The pinned original setup source
installs the selector contract and IA32_FMASK 0x47700. Successful execution of
those original providers is an entry precondition; static bytes are not a CPU
MSR observation.

The complete callback save/alignment/observation prefix and three-root bridge
transport are checked. The mutable 160-byte capture is intentionally in the
upper part of its owned stack. It is strictly above the callback return slot,
callee-save slots and every deeper native frame. Existing HIA bounds/loan
contracts govern accesses to that root. Independent process/runtime roots
exclude all four active stacks.

The proof includes the real native frame bridge. In the explicit direct-frame
baseline it binds the original u32 status-16 comparison. In the NONBLOCK mode,
begin must return zero before that bridge is called; every bridge return passes
its original u32 status to end. The subsequent status-16 comparison and nonzero
fail-stop test consume the full-u64 end result. Restoration and lifecycle
reconciliation therefore occur before either terminal or ordinary status routing.

## Native call graph and bound

The original Analyzer is used unchanged for all reachable bridge functions,
the callback observer when present, both NONBLOCK entries when present, the
publisher when present, and same-stack fatal_status. Every raw object
is reread, original rel32 calls are resolved, and complete loaded text is
checked in both containers. Public anchors remain unique and complete.

The maximum is taken over:

- The capture and its temporary guard scratch.
- The derived 224-byte callback prefix.
- 224 plus the callback observer CALL return slot and actual observer transitive bound.
- 224 plus the NONBLOCK begin CALL return slot and its actual transitive bound.
- 224 plus the bridge CALL return slot and actual bridge transitive bound.
- 224 plus the NONBLOCK end CALL return slot and its actual transitive bound.
- 224 plus the publisher CALL return slot and actual publisher transitive bound.
- 224 plus the actual same-stack fatal_status transitive bound.

Sequential calls have returned before their successor starts, so their peaks
are compared by maximum, never accumulated as simultaneous frames. The two new
entries must be exports of the same whole, relocation-free ordinary object.
Three times this maximum plus 4096 must fit 262144. Enlarging a native frame
cannot pass by changing a saved JSON measurement.

A software jump to fatal_status retains the syscall stack. It does not acquire
the separate IST1 hardware/stub/GPR debt. Its real R12-save/alignment envelope
and preserved stop-report provider are included. A further exception is
excluded. Unknown instructions/stack mutations, misaligned calls, inconsistent
merges, recursion, unresolved indirect native calls and stack handoffs fail
closed. The original CLI/HLT terminal remains mandatory.

This does not qualify normal user return, IRQ or nested entry, NMI, SMP,
scheduling, speculative behavior, compiler correctness or general memory safety.

## Explicit baseline and HIA modes

The API is
`prove(executable, physical_binding, *, expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1', expected_nonblock_kind='hia-nonblock-bracket-v1')`.

The v3 default requires the HIA callback observer, HIA exit publisher and the
paired NONBLOCK interval.
It binds the observer's exact 30-byte arguments, incoming RDI to R8 scalar move,
pre-call RSP to R9 scalar move, direct call and full-u64 refusal guard before the
original bridge. The publisher still requires its exact two-root transport,
direct call, full-u64 guard and adjacent CLI/HLT. Legacy assembly cannot satisfy
any of these defaults. The NONBLOCK mode additionally binds the exact 24-byte
begin arguments and full-width guard, original 35-byte bridge arguments,
27-byte end arguments beginning with EAX to R8D, and the full-u64 terminal
selector. No conditional branch can skip end after a normal bridge return.

The architectural prologue remains the same six pushes plus eight-byte
adjustment. The RSP scalar is therefore still syscall_top minus 224, observed
before the observer call adds its own return slot and full transitive native
frame. The captured-frame scalar remains syscall_top minus 160. These scalar
values are derived from actual entry/prologue instructions, not validated or
dereferenced by the ordinary observer.

An independent predecessor qualification must explicitly request
original-assembly-publication-v1, original-assembly-observation-v1 and
original-direct-frame-v1. All three modes are explicit, independent API/CLI
arguments. A 94-object predecessor selects the HIA publisher but old callback
and direct-frame modes; a 95-object predecessor selects both HIA observer and
publisher but must still explicitly select the direct-frame mode. The old exit mode binds all four old word-copy
instructions and phase-16 publication. It refuses partial new integration
labels or an image containing the HIA publisher. Its report grants no credit
to the later HIA image. The old callback mode likewise binds all five original
observation publications and refuses any new observer export or partial labels.
The direct-frame mode rejects either NONBLOCK export or partial integration
labels. All three choices are included in the proof input digest and receipt.

The CLI qualifier first runs the complete runtime verifier. Future normal
runtime integration must require the HIA mode's recomputed receipt. The
unchanged process guest campaign remains independently required.

## Authored negative campaign

After verifying the complete original runtime and its exact positive proof,
the v3 test requires 58 static rejection controls for the HIA observer. The
explicit old-callback baseline uses 49. This preserves v2's existing 57/48
controls and adds one requested-NONBLOCK-mode refusal using byte-identical
images. No new machine-code mutation experiment or invalid-memory probe is
introduced for NONBLOCK. These are source-version-specific expectations, not
execution counts.

| Class | Count | Evidence |
| --- | ---: | --- |
| GS/setup, callback, branch, exit, fatal and container binding | 23 | Actual copied images with refreshed identities |
| New observer scalar/root/call/full-width-guard binding | 9 | Actual copied images; required only for HIA callback mode |
| Capture instruction/debt parser | 9 | Actual altered native bytes; narrow parser stage |
| Native margin, extent, alignment, recursion and indirect calls | 5 | Copied raw object and both images with refreshed hashes |
| Extent, claimed root, missing/duplicate inventory and permissions | 5 | ELF symbol/header or explicit inventory changes |
| Fixed capacity, factor, reserve and hardware-frame policy | 4 | Separate altered policy files |
| Wrong explicit exit, callback and NONBLOCK modes | 3 | Positive image under each wrong requested mode |

Capture parser controls intentionally lack original release-text custody.
They exercise only the lower-level parser and cannot qualify changed images.

Native frame controls alter a reachable frame and copied raw object
consistently, reaching the Analyzer. A 100000-byte frame must fail the existing
margin; a 262144-byte frame must exhaust the reservation; an eight-byte change
must break call alignment. An actual internal call is also changed into
recursion or an unresolved indirect call. Those copies are neither executed
nor granted original compiler/prelink admission.

All original objects/images remain unchanged. Source/tool receipts, copied
objects/images, byte/symbol/header manifests, negative results and the
positive proof are retained and reread. Guest executions remain zero, and full
Linux acceptance remains HOLD.


## NONBLOCK context and live-frame limits

The new owner receives the original 160-byte capture at syscall_top minus 160
and the existing 122880-byte context at 0x401000. The raw root is deliberately
inside the owned syscall capture prefix. It is above the callback return slot,
saved registers and all native allocations below syscall_top minus 224. The
context is disjoint from every active stack. Both roots require writable,
non-executable PT_LOAD custody in both linked ELF containers.

The sidecar is context[119040,119200); its initial 160 bytes must be zero in
both images. Canonical VFS state remains context[70112,79136), with canonical
OFD flags still restricted to zero or O_APPEND. The reviewed owner source and
all 15 lifecycle/tail provider sources are pinned and reread. Their current
single-BSP admitted contracts preserve context[119040,122880) across the one
original frame invocation. This source/contract obligation does not follow
merely from stack arithmetic and is not generalized to arbitrary future
providers, corrupt contexts or a combined close-and-reallocate operation.

A successful proof grants stack and transport credit only. The separate host
campaign checks legal normal-return transactions and Linux reference results;
the separate regular-file guest campaign must establish actual kernel behavior.


## v4 ordinary normal-completion extension

Version 4 binds the callback-finish call and exact normal callback return,
while retaining every v3 entry/observer/NONBLOCK/bridge/exit/fail-stop
obligation above and every complete original object.

The explicit completion kinds are `original-assembly-completion-v1` and
`hia-callback-finish-v1`. HIA is the default required by runtime98; both
images and the proof-input digest bind that selection.

The finish owner takes readonly frame160, mutable runtime512 and the full
frame-pointer scalar. Its 27-byte arguments, direct CALL, 9-byte full-RAX
guard, 7-byte captured-pointer reload and original 15-byte restore/RET form
one exact 63-byte tail. Zero component status must be replaced by the
captured-frame address in RAX before the architectural callback RET.

The independent peak is `224 + 8 + C`, with C measured over the entire
final-image finish object and every reachable private call. It joins all
existing peaks by maximum. The 262144 capacity, factor3 and reserve4096
remain fixed. No standalone bound is substituted.

The epilogue derives 56 bytes released, debt168 before RET and debt160 after.
The actual callback return target and captured-pointer value are bound.
Subsequent privileged frame validation and architectural IRET remain outside
this additional proof; ordinary-user-return and nested-entry credit remain
false.

The v4 default preserves all 58 v3 controls and adds 30 completion refusals
(88 authored controls). Two synchronized copied-object/image allocation
witnesses reach the unchanged margin and extent checks. No altered object or
image is executed. Explicit legacy completion adds only a requested-mode
refusal to its corresponding prior inventory.

See [the runtime98 contract](native-disk-init-callback-finish-runtime.md) for
physical roots, source/object custody, 53 claim controls and separate observed
component evidence. These full-image campaigns are requirements pending
execution; component-host success does not grant runtime98 qualification.
