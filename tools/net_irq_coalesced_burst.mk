# Directed real-DMA bursts and causal negative controls for native INTx.
NET_IRQ_COALESCED_BURST_OUTPUT ?= build/net-irq-coalesced-burst

.PHONY: test-net-irq-coalesced-burst test-net-irq-coalesced
test-net-irq-coalesced-burst:
	$(PYTHON) -B tests/test_net_irq_coalesced_burst.py --core-compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" --output "$(NET_IRQ_COALESCED_BURST_OUTPUT)"

test-net-irq-coalesced: test-net-irq-coalesced-linux test-net-irq-coalesced-burst
