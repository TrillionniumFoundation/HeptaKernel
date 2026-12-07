# Independent actual Linux userspace peer for the native HIA TCP6 endpoint.
LINUX_REFERENCE_NET_BUILD ?=
NET_TCP6_LINUX_PEER_OUTPUT ?= build/net-tcp6-linux-peer
NET_TCP6_LINUX_IRQ_OUTPUT ?= build/net-tcp6-linux-irq

.PHONY: test-net-tcp6-linux-peer test-net-tcp6-linux-irq

test-net-tcp6-linux-peer:
	$(PYTHON) -B tests/test_net_tcp6_linux_peer.py --linux-root "$(LINUX_REFERENCE_ROOT)" --kernel-build "$(LINUX_REFERENCE_NET_BUILD)" --qemu "$(QEMU)" --qemu-binary "$(LINUX_REFERENCE_QEMU_BINARY)" --core-compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(NET_TCP6_LINUX_PEER_OUTPUT)"

# Boundary probe: a genuine peer may hit unsupported INTx concurrency and FAIL.
test-net-tcp6-linux-irq:
	$(PYTHON) -B tests/test_net_tcp6_linux_irq.py --kernel-build "$(LINUX_REFERENCE_NET_BUILD)" --qemu "$(QEMU)" --qemu-binary "$(LINUX_REFERENCE_QEMU_BINARY)" --core-compiler "$(HEPTA_COMPILER)" --kernel-rf-compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --output "$(NET_TCP6_LINUX_IRQ_OUTPUT)"
