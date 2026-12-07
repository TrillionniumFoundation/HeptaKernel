# Seven native protocols with retained TCP ownership through actual legacy INTx.
NET_TCP6_IRQ_OUTPUT ?= build/net-tcp6-irq

.PHONY: test-net-tcp6-irq
test-net-tcp6-irq:
	$(PYTHON) -B tests/test_net_tcp6_irq.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) --output "$(NET_TCP6_IRQ_OUTPUT)"
