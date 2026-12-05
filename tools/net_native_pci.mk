# Typed native PCI configuration followed by actual external e1000 traffic.
NATIVE_PCI_OUTPUT ?= build/net-native-pci
.PHONY: test-net-native-pci
test-net-native-pci: check-compiler | build
	$(PYTHON) -I -S -B tests/test_net_native_pci.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$(NATIVE_PCI_OUTPUT)"

# Runtime native discovery, firmware bridge routes and discovered BAR ownership.
DISCOVERED_PCI_OUTPUT ?= build/net-discovered-pci
.PHONY: test-net-discovered-pci
test-net-discovered-pci: check-compiler | build
	$(PYTHON) -I -S -B tests/test_net_discovered_pci.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$(DISCOVERED_PCI_OUTPUT)"
