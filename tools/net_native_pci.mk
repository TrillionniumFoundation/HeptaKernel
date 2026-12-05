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

.PHONY: test-net-discovered-endpoint
test-net-discovered-endpoint: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-discovered-endpoint.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_discovered_endpoint.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-discovered-endpoint-report.json

.PHONY: test-net-burst-rx
test-net-burst-rx: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-burst-rx.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_burst_rx.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-burst-rx-report.json
