# Current CPL3 syscall-exit stack proof (v2)

## Normal-return extension in the 91-object runtime

The v3 checker also follows ordinary callback completion into the released
capture entry's complete guard, register-restore, SWAPGS and IRETQ sequence.
It binds the original HIA completion owner, all 27 argument bytes, the
full-width status guard and the required captured-frame reload into RAX.
The normal path uses the original 262,144-byte capacity and unchanged
three-times-maximum plus 4,096-byte reserve rule. The original terminal and
fail-stop checks remain. See [the completion integration](native-disk-init-callback-finish-runtime.md)
for the exact scope and reproduction commands. Historical v2 observations
below remain attributed to their original terminal-only sources.


This is a separate proof of the existing 262144-byte syscall reservation for
the current single-BSP terminal-exit path. It leaves the boot and IST1 fault
checkers, their policies, every compiler lock, and every stack extent unchanged.
No privileged function or changed image is executed by this checker.

The runtime90 builder requires explicit `hia-exit-publish-v1` exit and
`hia-callback-observe-v1` callback modes. It retains the 89-object native
fault/exit predecessor and appends the original ordinary callback observer.
The symbol binder also explicitly requires `hia-fault-publish-v1`; neither
exit nor callback mode can select an older assembly fault path. The verifier
recomputes the complete proof against the actual images and source inputs.

Numeric native bounds and a PASS receipt require an actual build and this exact
checker. The discussion and control counts below are a specification, not a
substitute for a successful receipt.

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

The proof includes the real native frame bridge. It binds the original u32
status-16 comparison and direct branch to process_exit, plus the distinct
nonzero refusal branch to fatal_status.

## Native call graph and bound

The original Analyzer is used unchanged for all reachable bridge functions,
the callback observer when present, the publisher when present, and same-stack
fatal_status. Every raw object
is reread, original rel32 calls are resolved, and complete loaded text is
checked in both containers. Public anchors remain unique and complete.

The maximum is taken over:

- The capture and its temporary guard scratch.
- The derived 224-byte callback prefix.
- 224 plus the callback observer CALL return slot and actual observer transitive bound.
- 224 plus the bridge CALL return slot and actual bridge transitive bound.
- 224 plus the publisher CALL return slot and actual publisher transitive bound.
- 224 plus the actual same-stack fatal_status transitive bound.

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
`prove(executable, physical_binding, *, expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1')`.

The v2 default requires both the HIA callback observer and HIA exit publisher.
It binds the observer's exact 30-byte arguments, incoming RDI to R8 scalar move,
pre-call RSP to R9 scalar move, direct call and full-u64 refusal guard before the
original bridge. The publisher still requires its exact two-root transport,
direct call, full-u64 guard and adjacent CLI/HLT. Legacy assembly cannot satisfy
either default.

The architectural prologue remains the same six pushes plus eight-byte
adjustment. The RSP scalar is therefore still syscall_top minus 224, observed
before the observer call adds its own return slot and full transitive native
frame. The captured-frame scalar remains syscall_top minus 160. These scalar
values are derived from actual entry/prologue instructions, not validated or
dereferenced by the ordinary observer.

An independent predecessor qualification must explicitly request
original-assembly-publication-v1 and original-assembly-observation-v1. The two
modes are explicit, independent API/CLI arguments. The 89-object predecessor
selects the HIA exit mode and original callback mode, while retaining its
explicit native-fault requirement. The old exit mode binds all four old word-copy
instructions and phase-16 publication. It refuses partial new integration
labels or an image containing the HIA publisher. Its report grants no credit
to the later HIA image. The old callback mode likewise binds all five original
observation publications and refuses any new observer export or partial labels.
Both mode choices are included in the proof input digest and output receipt.

The CLI qualifier first runs the complete runtime verifier. Runtime90 requires
both HIA modes and the native-fault binding during build and verification.
The unchanged process guest campaign remains independently required. This
proof grants no normal callback-return or post-callback IRET coverage; those
paths need a separate extension before receiving that credit.

```sh
python3 -B tools/check_disk_init_syscall_exit_stack.py \
  --runtime-report RUNTIME_REPORT --output PROOF_JSON \
  --exit-kind hia-exit-publish-v1 --callback-kind hia-callback-observe-v1
python3 -B tests/test_disk_init_syscall_exit_stack.py \
  --runtime-report RUNTIME_REPORT --output FRESH_CONTROLS_DIRECTORY \
  --exit-kind hia-exit-publish-v1 --callback-kind hia-callback-observe-v1
```

## Authored negative campaign

After verifying the complete original runtime and its exact positive proof,
the v2 test requires 57 static rejection controls for the HIA observer. The
explicit old-callback baseline uses 48: the original v1 campaign's 47 controls
plus a wrong-callback-kind refusal, without the nine new observer transport
controls. These are source-version-specific expectations, not execution counts.

| Class | Count | Evidence |
| --- | ---: | --- |
| GS/setup, callback, branch, exit, fatal and container binding | 23 | Actual copied images with refreshed identities |
| New observer scalar/root/call/full-width-guard binding | 9 | Actual copied images; required only for HIA callback mode |
| Capture instruction/debt parser | 9 | Actual altered native bytes; narrow parser stage |
| Native margin, extent, alignment, recursion and indirect calls | 5 | Copied raw object and both images with refreshed hashes |
| Extent, claimed root, missing/duplicate inventory and permissions | 5 | ELF symbol/header or explicit inventory changes |
| Fixed capacity, factor, reserve and hardware-frame policy | 4 | Separate altered policy files |
| Wrong explicit exit and callback modes | 2 | Positive image under each wrong requested mode |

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
