# Native e1000 INTx work in progress

Status: source under construction, not compiled or qualified. The executor was reclaimed during implementation. This checkpoint preserves work; it is not acceptance evidence.

The proposed bounded profile is a single BSP, fixed e1000 00:03.0 / MMIO 0xf0000000 / DMA 0x400000, one externally supplied frame in flight, a 16-entry RX ring and a separate 16-entry TX ring. The new native HIA callback must observe descriptor completion inside a hardware IRQ, clear device ICR, verify PCI INTx deassertion, issue and verify slave/master PIC EOIs, then publish worker state. The worker must sleep with STI/HLT/CLI and never poll RX or TX descriptor completion.

src/net_e1000_irq_queue.hepta composes the existing split queue without changing its function bodies, then adds IRQ dispatch, setup, submission and release state transitions. GS_BASE is fixed to a separately mapped 0x500000 descriptor and bounded log reservation. A future test fixture must point the IRQ IDT gate directly at src/x86_native_kernel_rf_irq.hepta and keep the original five-protocol endpoint source and independent wire oracle. No UDP6 integration is claimed here.

Remaining before qualification: compile source under the locked RF compiler; finish the independent fixture and host harness; execute real PC and Q35 traffic with RX/TX ring wrap and malformed-then-valid recovery; preserve every ICR, ISR, PCI status, queue pointer and packet trace; prove wrong EOI, skipped ICR clear, and masked IMS prevent completion; freeze and publish source/object/image identities and original failure evidence. Full Linux acceptance remains HOLD. Bootstrap and the test observer remain explicitly non-HIA.
