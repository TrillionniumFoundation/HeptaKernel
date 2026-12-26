# Checkpoint 249: deferred IRQ observer review

## Delivered source

The candidate is `tests/fixtures/x86_owner_lease_deferred_observer_v1.S`. Six exact edits invert to the complete checkpoint-248 caller. The candidate adds 2,706 source bytes, preserves the entire 66,280-byte BSS, and retains the existing 26-function HIA protocol link contract.

The PENDING callback now checks the held epoch, guards, predecessor generation, previously selected cell, parked frame, and current IRQ frame. Its two exact task loops preserve RSP and the 15 saved general registers; RIP and legal arithmetic flags may change. An initial exact epoch 2-to-3 acquisition is retained through permitted later IRQs. Every nonzero f25 result, including partial/published statuses 13 and 14, permanently quarantines the fixture.

## Recorded reviews

Use `row-map.json` to resolve every complete input body and identity. The corrected author checker takes its 11 roles in the manifest validation order and returns the full 800-check result. The independent checker takes the 17 roles in its index and returns the full 1,175-check result. Root invoked each corrected review once and compared the entire canonical result, including all finite data, with the saved expected body. The old author result and qualification are retained as superseded history.

The independent module does not invoke the author checkers, models, assembler, emitter, HIA VM, raw entry or any native path. This checkpoint adds no execution workflow or default integration hook.

## Alignment correction

For an intermediate restore RSP, a hypothetical same-stack IRQ capture begins at `(RSP & ~15) - 160`. The revision corrects 16 odd-POP addresses in a 32-row table. The assembly source and all other author-result fields remain identical. The full checker-span and result-row inverse is retained. Every corrected nested capture is below the required fresh task frame.

## Remaining lifecycle work

The source and finite-data results depend on the stated no-error-code, same-stack, IST0, five-hardware-word plus 15-GPR IRQ contract. Two matching-data forgery cases remain because matching data alone cannot establish real IRQ entry or successful IRET. Actual linking, physical mapping and lifetime authority, cross-cell atomicity, and NMI/SMI/SMP/DMA/legacy-writer exclusion remain open. Safe final release and reclamation require a genuine quiescent path outside the two registered stacks and are not implemented here. Whole-Linux coverage remains unchanged.
