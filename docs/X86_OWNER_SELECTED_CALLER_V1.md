# Isolated caller using HIA-selected owner handoff

This is a source-only candidate. It has not been assembled, linked, compiled or executed. No default, build, test, native, guest or runtime hook is added.

## Concrete change

The complete parent is deferred-observer assembly `75071e90b7a52b2e518175b5cd31d858d0cf5b00`. The new assembly is `d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5`. Seven complete reversible edits replace the old owner f4 selection, assembly cell dereference and five-word f25 call with one four-word f26 call.

The actual call registers are:

| Register | Value |
|---|---|
| RDI | Address of the real linked owner_registration allocation |
| RSI | Complete old owner generation in owner_lease_prior |
| RDX | Exact remembered held token |
| RCX | RBP, the current raw160 frame address supplied to this callback |

The HIA source is `5fd48d0d22791820616d90bac2c79e0609dba785`. Its original26 functions are unchanged; f26 is the27th. It performs actual cell selection, complete frame-word observation and the held mutation transaction. It returns the originally read physical frame only after success, or zero on every ordinary failure.

The assembly's old-generation parity still derives the selected-cell address for the deferred observer's diagnostic. It does not dereference that address or use it as HIA authority. Old even records task1_frame; old odd records task0_frame.

## Public results and permanent isolation

The raw f26 return is stored in both owner_lease_last_result and owner_lease_selected_frame before the zero test. A zero result goes directly to permanent phase4 CLI/HLT quarantine. It never reaches EOI, PENDING or callback RET.

Zero can follow partial transfer or this call's successful owner publication followed by a failed check. The caller does not reconstruct an internal f25 status. It does not infer unchanged state, retryability or permission to release. There is no retry, owner rollback, epoch reset, release or reclamation path.

For a nonzero result, R13 preserves that exact physical frame through the unchanged guard/token checks, EOI and return. The cell remains empty after take; the caller does not reread it to manufacture a return value.

owner_lease_last_status is renamed owner_lease_last_result at the same .bss-relative offset66272. Earlier f19/f21 stages record their public returns there. After f26 it is a physical-frame-or-zero value. EOI continues to use the separate eoi_status word; EOI1/6/U64_MAX do not replace the saved physical result.

## Preserved deferred observer

The existing genuine-next-IRQ checks remain in source. They require held3 and epoch3, all guards, previous prior+1 without wrap, remembered selected cell/frame, current RDI equal to the prior selected frame, empty current slot and the other slot containing its parked top-160 frame. All original current RIP, RSP, CS, SS, saved-IF and fifteen GPR checks still precede f26.

The corrected parent ISA premise is explicitly retained. IA-32e interrupt entry aligns RSP before pushing; this no-error-code gate adds five hardware words and fifteen explicit GPR pushes. Thus the fixed no-stack-use tasks produce raw frame top-160. For an intermediate restore stack F+8*k, a hypothetical same-stack capture is:

`align_down16(F+8*k)-160 = F+16*floor(k/2)-160`

The32 parent rows for two frames and k=0..15 use the corrected offsets −160,−160,…,−48,−48. The old unaligned odd-POP table is not reused. These are finite arithmetic facts under the stated gate/frame premises, not hardware observations or authorization for NMI/IST paths.

A copied equal byte payload cannot prove a real IRQ or IRET. The actual immutable gate, live IF0, BSP/APIC identity, fixed task loops and mapped lifetime remain required. Saved RIP/flags may advance; no historical160-byte equality test is added.

## Symbol and storage contract

The inert link contract isolates all27 owner symbols, including private helpers and unchanged f25, from the original scheduler f0..f13. f26 maps to hia_owner_lease_select_mutate. The remaining owner calls in this assembly are f19 initialization and the sole first-callback f21 acquisition. Bare f4 still names the scheduler EOI function.

No link command or executable wrapper is provided. Existing compiler/source-encoding differences are not presented as observed linked-binary equivalence.

The entire .bss-relative layout remains66,280 bytes. No allocation or storage extent is added. R80, E8, guards, triad, both stacks, diagnostic cell/frame and EOI fields retain their original offsets; only the diagnostic label at66272 changes name. Absolute runtime addresses are not fabricated from these relative offsets.

The new HIA call remains four frames and four words, with the frozen1,132 instruction/183 block conservative bound. The unchanged limits are65,536 instructions,8,192 blocks,16 physical words and131,072 HIA source bytes. The old f2 66-instruction block is outside the f26 closure; this assembly and kernel-tlb source are not claimed to be ordinary VM inputs.

## Finite validation scope

The conditional capture_checked suffix model uses complete frozen f26 mathematical results. Its65 cases retain50 explicit mutation/selection interference scenarios, five generation boundaries, three EOI failures, four guard failures, two later epoch changes and an ISR-clear failure. The inputs use a clearly conditional two-MiB .bss base for arithmetic. Some adversarial suffix inputs do not assert reachability through the unchanged prefix.

All65 complete outputs are frozen. They include six zero f26 results after own owner publication: every one quarantines without EOI or RET. EOI outcomes are separately recorded. The checker also follows a finite chain of cooperative numeric handoffs through the preserved deferred predicate and checks exhaustion, diagnostic continuity, no reacquisition and no release.

The complete source inverse,27-symbol link contract, ABI, independent deferred predicate, conditional reference and cases remain reviewable as immutable Git inputs. All checking is text and finite JavaScript mathematics; no assembler, HIA, VM or native instruction is executed.

## Still outside this component

Token3 remains held across callback RET, terminal frame checks, all fifteen POPs, IRET and the tasks' lifetimes. The last POP still leaves forty IRET bytes to consume. No final release point is implemented.

Actual resource ownership, immutable R publication, stale-pointer lifetime, authentic frame capture, terminal live-state checks, uncooperating legacy writers, NMI/SMI/SMP/DMA and eventual physical reclamation remain separate obligations. Kernel CS24/SS16 is not converted into user CS67/SS59. This candidate creates no A1960/Q304 producer or completion receipt.
