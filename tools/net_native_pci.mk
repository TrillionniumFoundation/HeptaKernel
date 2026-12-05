# Typed native PCI configuration followed by actual external e1000 traffic.
NATIVE_PCI_OUTPUT ?= build/net-native-pci
.PHONY: test-net-native-pci
test-net-native-pci: check-compiler | build
	$(PYTHON) -I -S -B tests/test_net_native_pci.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$(NATIVE_PCI_OUTPUT)"
