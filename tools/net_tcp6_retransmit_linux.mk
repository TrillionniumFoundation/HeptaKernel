# Actual upstream Linux sockets and explicit original-frame loss against HIA.
NET_TCP6_TX_SELECT_OUTPUT ?= build/net-tcp6-tx-select
NET_TCP6_LINUX_RETRANSMIT_OUTPUT ?= build/net-tcp6-linux-retransmit
LINUX_REFERENCE_NET_BUILD ?=

.PHONY: test-net-tcp6-tx-select test-net-tcp6-linux-retransmit

test-net-tcp6-tx-select:
	$(PYTHON) -B tests/test_net_tcp6_retransmit_tx_select.py --compiler "$(HEPTA_COMPILER)" --output "$(NET_TCP6_TX_SELECT_OUTPUT)"

test-net-tcp6-linux-retransmit:
	$(PYTHON) -B tests/test_net_tcp6_retransmit_linux_peer.py --kernel-build "$(LINUX_REFERENCE_NET_BUILD)" --qemu "$(QEMU)" --qemu-binary "$(LINUX_REFERENCE_QEMU_BINARY)" --core-compiler "$(HEPTA_COMPILER)" --kernel-rf-compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --output "$(NET_TCP6_LINUX_RETRANSMIT_OUTPUT)"
