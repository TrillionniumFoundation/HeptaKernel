# Deferred observation of an owner handoff

## Status and source boundary

This is an isolated assembly source candidate above caller `78fabab52426d99c9718299436224f2d55c41bc1`. Its complete source is `75071e90b7a52b2e518175b5cd31d858d0cf5b00` (31,541 bytes). The six exact parent edits are preserved in `852592a137c4e70c76e96bcf1cf442700e1629af`. The candidate does not change the parent file, the linked HIA protocol, the existing IRQ emitter or the terminal restore operation.

The new branch lets a later genuine ordinary timer IRQ continue under the same held CPU lease after checking the previous handoff tuple and the current captured frame. It does not release the lease. Both task stacks and their registered cells remain permanent.

Only source bytes, control flow and finite data have been checked. No assembler, compiler, Python, HIA/VM, native, guest or hardware execution was performed. No producer, default runtime or main branch was changed. The existing linked-object and physical execution qualifications remain open.

The standalone ABI is `compatibility/x86-owner-lease-deferred-observer-v1-abi.json`; the corrected static checker is `tests/fixtures/x86_owner_lease_deferred_observer_v1/review.js.txt`.

## Parent model and geometry

Historical ABI `0918c35b81b430b7bf143401de2d52dfc56cd311` is retained only as the exact geometry and limit input to the original eleven-role static checker. It is not the current parent status model.

The corrected parent ABI is `a9179897f269fd6c95a0882a39d91f6b011487e7`, and its corrected reference is `15f464c094eed8bc18c60ce628de9965f0d2264b`. Those preserve the source and geometry while separating two status fields: f19/f21/f25 write `owner_lease_last_status`; scheduler EOI writes `eoi_status`. EOI does not overwrite the mutation status. The model's `eoi_status_written` describes whether its modeled path reached that assignment; it is not a physical-event receipt. Neither parent reference was run as part of this review.

The original 66,280-byte BSS allocation is unchanged. No lease record, frame buffer, new HIA function or allocation was added. The source continues to call the original f19 initialization, f21 acquire, f4 slot selection and f25 held mutation interfaces.

## Actual capture and the fixed task stacks

The source installs the existing raw gate in the timer IDT entry with interrupt-gate type 0x8e and IST zero. The GS dispatcher descriptor names `irq_dispatch`. That raw gate saves fifteen GPRs and passes their actual frame address in RDI. The callback returns a selected frame address in RAX. A slot-cell address and the frame stored in that cell are different values.

This contract uses the existing kernel selectors CS=24 and SS=16. It does not use the separate user-frame selectors CS=67 and SS=59.

For the specified no-error-code 64-bit interrupt, the hardware portion contains five eight-byte values: RIP, CS, RFLAGS, RSP and SS. The emitter adds fifteen eight-byte GPR saves. Intel documents the stack-alignment and return rules in [SDM Vol.3A §§5.14.2–5.14.3, official archived edition](https://www.intel.com/content/dam/support/us/en/documents/processors/pentium4/sb/25366821.pdf): entry first aligns RSP, and 64-bit IRET restores SS:RSP. The corresponding current sections are [§§7.14.2–7.14.3 in revision090](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf), supplied and checked by the root reviewer; this subreview independently retrieved the archived official edition.

The resulting address calculation is:

```text
raw_frame = align_down16(interrupted_RSP) - 5*8 - 15*8
          = align_down16(interrupted_RSP) - 160
```

Each fixed task starts with RSP equal to its aligned stack top. Its entire loop contains only comparisons, branches and an increment of its memory progress counter. There is no call, push, pop or RSP-changing instruction, and no GPR-writing instruction. Consequently each later ordinary capture from that loop has the same address `stack_top-160`.

The new checks require both the remembered selected-frame address and that current task's exact `stack_top-160` address. They also require the saved RSP to equal the stack top, the RIP to lie within that task's original loop interval and all fifteen saved GPRs to equal its constants.

The frame's bytes do not stay identical. RIP advances within the loop, comparisons and increments change arithmetic flags, and the next capture overwrites the consumed frame. The observer intentionally avoids comparing the current frame against historical bytes. The existing terminal precheck enforces its complete allowed RFLAGS mask 0xAD7 and required bit1; the callback additionally requires saved IF=1. Live IF remains zero along the real interrupt-gate callback/terminal path.

## What remains live after callback RET

The frozen frame encoding is 213 bytes. Within that encoding, the stack switch is at byte183 and IRET starts at byte209. These are offsets in the restore encoding, not in the complete IRQ prefix.

| Stage | Memory still needed |
|---|---|
| Callback RET and terminal prechecks | The callback's old working stack and all160 selected-frame bytes |
| After MOV to selected RSP | Selected offsets0–119 are consumed by fifteen POPs |
| After the final POP | Selected offsets120–159 still supply RIP, CS, RFLAGS, RSP and SS to IRET |
| After successful IRET | The selected task stack remains active; the other task's parked frame remains live |

The abandoned callback working area must not be confused with the old task's parked frame. Abandoning the first does not authorize reclaiming the second. The candidate adds no terminal completion hook or cleanup call.

Under the specified real interrupt gate and live-IF0 path, another ordinary maskable IRQ cannot be admitted in the POP/IRET interval. The saved IF1 becomes effective through a successful return. This is a conditional architectural argument, not an authentication mechanism for arbitrary memory.

### Corrected nested-entry arithmetic

The previous checker omitted the hardware alignment step in a counterfactual table of same-stack nesting during the POP sequence. For selected frame F aligned to16 and k completed POPs:

```text
intermediate_RSP = F + 8*k
nested_raw_frame = align_down16(intermediate_RSP) - 160
                 = F + 16*floor(k/2) - 160
```

For k=0 through15 the relative offsets are:

```text
-160,-160,-144,-144,-128,-128,-112,-112,
 -96, -96, -80, -80, -64, -64, -48, -48
```

Every address is aligned and lies below F, so it fails the candidate's exact-frame comparison. The odd-k addresses in the old table were eight bytes too high. The correction changes sixteen rows across the two slots, without changing the source or the rejection conclusion. It does not extend the caller contract to NMI, IST, faults or a different privilege/frame shape.

## Lease and generation progression

The inherited bootstrap first obtains the exact ready/free token2. The first callback performs the sole f21 operation0 acquisition and requires result3. Thereafter token3 stays held through callback RET, frame consumption, task execution and later accepted IRQs. The stored free2 value is a provenance latch; it is never used for another acquisition.

The phase values are:

| Value | Meaning |
|---:|---|
| 0 | Fresh registration state |
| 1 | Ready after f19 returned2 |
| 2 | Current callback holds and validates the lease |
| 3 | Pending selected-frame consumption; a later genuine IRQ may be observed |
| 4 | Permanent quarantine |

A later callback enters the observer only from phase3. It checks held3, actual epoch3, the registration and epoch guards, and the full-width owner successor. If the previous owner was p, the current owner must be exactly p+1. The old slot is p&1 and the selected slot is its complement. The selected slot must now be empty; the old slot must contain its own `top-160` parked frame. The remembered cell and frame must name the selected slot and the actual current capture. Then the unchanged current-task checks run before another selection and mutation.

The owner generation and lease epoch are distinct quantities. The full-u64 predecessor is limited to 18,446,744,073,709,551,613 (U64_MAX−2), so adding one cannot wrap. U64_MAX−1 may be observed as the final valid successor. Its next f25 mutation refuses before changing owner state. There is no reset, silent truncation, new incarnation or wraparound permission.

Only f25 status zero reaches the postchecks, EOI and RET. All nonzero values enter permanent quarantine, including ordinary6/9/11 and partial13/14. Status13 can leave this invocation's unpublished partial mutation; status14 can follow its publication and a failed postcheck. The assembly performs no rollback, repair, retry or release. A trap receives no new recovery path.

After success the source keeps the lease held, sets phase3, performs the existing EOI operation, checks its separate result and verifies ISR-clear and epoch3 before returning the selected frame.

## Required ownership and provenance

The observer is valid only within the fixed caller's real environment: the unchanged linked raw gate and restore bytes; correct mapped IDT, GS and GDT state; the permanent registered task stacks and guards; the actual BSP/APIC-ID0 path; and the fixed task loops.

The source checks the expected ISR bit, an unmasked timer and BSP identifier. Those local observations do not serialize other CPUs or authenticate a complete transaction. Competing writers must actually honor the same lease. Legacy mutators do not become participants because this source records token3. NMI/SMI handlers, alternate IST stacks, DMA, faults and external agents require separate ownership analysis.

The finite review includes an equal-data counterexample: an arbitrary supplied payload with the same numerical tuple passes the data predicate despite having no real IRQ or IRET origin. Therefore the predicate must never be presented as standalone proof that terminal consumption occurred. It relies on the real, unchanged entry path and its execution premises.

Final release and allocation reclamation remain unimplemented. They require a proven quiescent path on a stack outside both registered task stacks, stopped consumers, exact-token release authority and ownership conditions for every relevant actor. This candidate supplies none of those final steps.

## Static reproduction and preserved history

The corrected entry is `reviewDeferredOwnerObserver(T,I)`. Its checker is `9fd2dd498a9aaa75d22a91a63922e5e8e3422b17`; its complete expected body is `28cdc4ef991cc36cd97d71eea100afc6c8dccc6a`. The result has800 static checks and222 finite data cases. Canonical serialization of the full returned object must equal the expected bytes.

The eleven exact input roles remain parent, candidate, inverse, abi, protocol, irq_emitter, frame_encoding, link, irq_entry, kernel_frame and kernel_lock. The `abi` role deliberately remains the historical0918 geometry input. The canonical manifest records every complete identity and the integrity helper; do not substitute this new ABI into that role.

Old checker `b13f04da961d20b05ebb0d76766cbb84e3f9d7af` and old expected `9d117eb81e5b886ca28b89a801c7fa79cc3bb8ec` are retained as historical artifacts with the incorrect odd-POP table. Revision inverse `16e54c2eaf87b23c36c19a6d3c84334789eeb08d` preserves the single exact checker edit and all sixteen old/new rows. Every other expected field is unchanged.

The existing HIA limits remain65,536 instructions,8,192 blocks,4 frames and16 physical parameters. The26 protocol functions are unchanged, including an inherited66-line block outside the new callback's HIA closure. This assembly/link candidate is not thereby made acceptable to the ordinary SOURCE VM. The static231-instruction callback count is a text count, not a generated native cost or execution measurement.
