# Isolated boot caller for the owner epoch lease

Status: **source candidate, not executed**. This adds a concrete caller copy at
`tests/fixtures/x86_owner_lease_caller_v1.S`. It is GNU preprocessed assembly,
not HIA. No build target, workflow, default callback, native test, or executable
harness is changed or added.

## The actual interface being adapted

The complete parent is `tests/fixtures/x86_native_owner_dispatch.S`,
Git e0186c31a62bdd4698a7b7db7b11160d94a7f8d4. Its independent boot layout
already contains two 16 KiB kernel stacks, low/high guards, and the contiguous
`task0_frame`, `task1_frame`, `active_task` triad. The parent link source
601f81ccb19e5516617312efaae2ba6eaca1a3a5 maps the owner f0/f1/f2/f3/f4 to
publish-frame/consume-frame/switch-frames/publish-owner/select-parked-slot.
The bare f4 in the timer object is a different function: EOI.

The new source adds real .bss declarations for registration80, epoch8,
four guard words, and eight private diagnostic/state words. Relative to
the same .bss origin, the original objects do not move. Eight alignment
bytes and 184 bytes of new storage increase .bss from 66,088 to 66,280 bytes.
The source uses relocatable symbol addresses; it does not accept a caller
record as a substitute for these allocations.

The original linker source 85006c7a61b8d3f1e952deb3dbb65e06d03251f7 places
the image at 1 MiB, aligns .bss to 4096, and asserts its end is strictly below
4 MiB. Under those unexecuted link/loader premises, all new registration
and original stack/triad regions meet the unchanged numeric domain.
The arithmetic proof does not claim an observed ELF, mapping, allocation,
or loader zero-fill. Registration initialization checks all R/E words are
zero and stops if they are not; it never resets them.

## Implemented source changes

1. Reject every inherited HIA_TEST macro. This is a separate fixed candidate,
   not another profile of the historical execution harness.
2. After the original two complete kernel frames are initialized, clear the
   running slot0 exactly as before. Initialize four private guard words and
   call f19 with addresses of the actual R80, E8, triad, top0 and top1.
   Require result2; store READY and expected-free2. Recompute the initial
   task0 frame address after the call because caller-saved registers may change.
3. At the first unmasked periodic IRQ callback, require READY, expected-free2,
   and the original ISR condition. Call f21(R,2,acquire0), require exact3,
   then record HELD. Load the old owner generation once.
4. Preserve the original interrupted task RIP/RSP and all 15 GPR checks.
   Saved CS is24 and SS is16; this is the kernel-frame contract, not the
   user-frame CS67/SS59 contract.
5. Call the original owner f4 with the old generation, require its exact
   parity-derived slot-cell address, then dereference that cell to obtain
   the physical numeric selected-frame address. Keep the cell address and
   frame value in separate fields.
6. Call frozen f25(R,old,held,current-frame,selected-frame). It uses the
   unchanged old park/take/publish implementations under repeated exact
   token checks. Require zero. Every nonzero status, including partial13
   and own-published14, enters quarantine without cleanup or assembly rollback.
7. Check guards and epoch, mark PENDING, perform the original timer EOI,
   check ISR cleared and the same held token again, then return the selected
   frame to the original raw IRQ terminal. There is no release call.
8. Any later callback rejects PENDING before acquiring or reading owner state.
   It enters cli/hlt quarantine. The old multi-quantum/four-switch success
   protocol and supervisor continuation are removed from this independent copy.

The source is deliberately not a sustained scheduler and cannot satisfy the
old harness's four-switch success output. Its practical progress is the
actual bootstrap and one complete cooperating owner mutation call path.

## Symbol and call boundaries

The HIA dependency remains exactly 727763b5328ddfd92fbb1a9892d16e03154e43e4.
All 26 owner symbols need distinct names when a future authorized link occurs,
including its private functions, because the existing timer object uses
f0..f13. The complete mapping is in the data-only link contract. The caller
uses only owner f19, f21, f4 and f25. It never calls owner f0, f1, f2 or f3
directly; those internal mutators remain reachable only through f25 in this
candidate's runtime mutation path.

The original timer setup, raw IRQ HIA source, initial kernel restore HIA
source, old owner source, registration source, default paths and historical
link/test sources are not modified. No assembler, linker, compiler,
interpreter, VM, process, hardware access or native test was invoked.

The four separate HIA entry closures have depths 3/4/1/4, respectively.
Their maximum physical block widths are 7/7/4/11. An assembly caller is not
a new HIA wrapper frame. The unchanged global bounds remain 65536 IR,
8192 blocks, 4 HIA frames and 16 physical parameters. The frozen f25
conservative bound remains 1125 IR/181 blocks. No total machine instruction
or native stack-byte bound is claimed for the assembly caller.

## Why the token remains held

The pinned kernel IRQ emitter10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe
performs the callback CALL and then appends the complete kernel frame
restore emitter1c877753070d215408c7f58d588f58abe39e5a45.
After the callback has returned, that sequence checks the selected pointer,
the full160-byte extent, live IF/CS/SS and saved kernel frame fields.
Only then does it set RSP, pop the 15 registers and execute IRETQ. It has no
lease-completion callback or exact-token release primitive at that boundary.

These sources are pinned to Hepta commit565ee9bb13c06e6aaf748611747617379b76c4c2.
The kernel lock and the original caller test name different compiler
identities. The package explicitly preserves that provenance boundary:
the sources establish the terminal placement; they do not assert that a
new or historical linked machine object was obtained or verified here.

A release inserted before EOI would allow a later exact acquire and a
second numeric mutation while the ISR predicate still holds, before the
first selected frame's downstream use. The finite counterexample records
that precise ordering gap. It does not claim real physical-current provenance
for the second data call, a reachable SMP/NMI execution, or an after-EOI attack.
A safe after-EOI release remains unproved by this package; it is not declared
impossible. Retaining HELD removes that release gap for cooperating
writers, but supplies no completion event. PENDING is an ordinary latch,
not proof that IRET happened, not physical ownership, and not a reclamation
receipt. Terminal success and terminal trap leave the same local latch.

The missing next interface must tie a real terminal/ownership-transfer
completion to the exact lease lifetime, protect both old and selected
frames until the proper consumer has finished, and authorize a single
nonwrapping release. No synthetic flag or B.magic is an acceptable substitute.
This candidate deliberately quarantines rather than inventing that event.

## Refusals, partial state and external limits

The two status fields are distinct storage. `owner_lease_last_status`
retains the last f19/f21/f25 result; after successful f25 it stays zero
even if EOI fails. The separate original `eoi_status` receives only the
timer f4 result and is initially zero in this single-handoff .bss lifetime.
The corrected finite model records both fields and whether EOI was reached.
The old merged-field model and its three incorrect EOI status rows remain
in the immutable diagnostic history; the assembly did not need a change.

The initializer may stop with partial R, initializing E1, or even magic
published but no successful return. Quarantine never clears this state.
The callback likewise preserves the exact partial f25 result. Status13
means this call did not publish; it does not imply an uncooperating writer
has left the global owner word unchanged. Status14 means this call already
published and a later check failed. No successful status proves a
multi-address atomic snapshot.

Epoch acquire is exactly2 to3 here. There is no release, wrap, reset,
reinitialization or replacement allocation in this source. The parent's
full nonwrapping contract remains unchanged. The finite model includes
full-u64 stale/MAX snapshots as explicitly external data, not as normal
fresh-boot histories.

The guard proof excludes complete R/E guard ranges, the triad, both full
16392-byte stack-and-guard ranges and all private state. Actual mapped RW
storage is still required: the old HIA CAS reads perform read-modify-write
operations even when the value is unchanged.

Uncooperating legacy mutators still exist elsewhere, including the unchanged
default caller. Holding this protocol's cell does not stop those old direct
writers, NMI, DMA or other CPUs. Boot ownership, valid physical mappings,
frame provenance and stability, immutable registration, stack capacity and
the real native/compiler ABI remain external obligations. The new path
does not create A1960 or a304-byte logical selected request, does not invoke
the logical plan/gate/IRQ-data bridge, and does not connect kernel frames
to user-mode return.

## Finite review contract

The independent text review reconstructs the exact whole parent from five
full-span edits; checks complete original BSS and frame creation text;
binds aliases, f19 arguments, acquire/select/frame-load/f25/EOI/RET ordering;
and checks failure routes, no post-registration direct triad writes, and no
lease-release path. It evaluates every possible 4096-aligned .bss base
satisfying the inherited image bounds as arithmetic, not as linking.

The 63 data cases use the frozen full f25 CAS/event model. They cover fresh
translations, token mismatches, stale phases, frame-check failures, guard/EOI
failures, partial status13/14, exact full-u64 generation boundaries, and
uncooperating-writer counterexamples. The caller model takes kernel-frame
predicate outcomes and terminal outcomes as explicit external inputs; it
does not decode assembly or claim execution. Actual source, HIA, VM,
compiler, native and physical qualification remain UNEXECUTED.
