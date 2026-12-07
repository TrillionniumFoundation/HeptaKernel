# Phase-masked native INTx with descriptor-bound receive continuation.
NET_IRQ_COALESCED_LINUX_OUTPUT ?= build/net-irq-coalesced-linux

.PHONY: test-net-irq-coalesced-linux
test-net-irq-coalesced-linux:
	$(PYTHON) -B tests/test_net_irq_coalesced_linux.py --kernel-build "$(LINUX_REFERENCE_NET_BUILD)" --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" --core-compiler "$(HEPTA_COMPILER)" --kernel-rf-compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --output "$(NET_IRQ_COALESCED_LINUX_OUTPUT)"
