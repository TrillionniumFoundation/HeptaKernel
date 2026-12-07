# Actual legacy INTx through the RF-preserving native HIA IRQ entry.
NET_E1000_IRQ_OUTPUT ?= build/net-e1000-irq

.PHONY: test-net-e1000-irq
test-net-e1000-irq:
	$(PYTHON) -B tests/test_net_e1000_irq.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) --output "$(NET_E1000_IRQ_OUTPUT)"
