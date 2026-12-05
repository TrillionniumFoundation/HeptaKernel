# Direct native HIA icmp6 replies through the existing independent e1000 queues.
.PHONY: test-net-icmp4-native test-net-icmp4

test-net-icmp4-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-icmp4-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_icmp4.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-icmp4-native-report.json

test-net-icmp4: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-icmp4-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_icmp4.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-icmp4-report.json

.PHONY: test-net-icmp6-native test-net-icmp6

test-net-icmp6-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-icmp6-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_icmp6.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-icmp6-native-report.json

test-net-icmp6: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-icmp6-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_icmp6.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-icmp6-report.json

# Direct native HIA endpoint replies through the existing independent e1000 queues.
.PHONY: test-net-endpoint-native test-net-endpoint

test-net-endpoint-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-endpoint-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_endpoint.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-endpoint-native-report.json

test-net-endpoint: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-endpoint-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_endpoint.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-endpoint-report.json

.PHONY: test-net-endpoint-native-pci
test-net-endpoint-native-pci: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-endpoint-native-pci.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_endpoint.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" --native-pci \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-endpoint-native-pci-report.json

.PHONY: test-net-neighbor-learning
test-net-neighbor-learning: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-neighbor-learning.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_neighbor_learning.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-neighbor-learning-report.json

.PHONY: test-net-ipv4-neighbor-learning
test-net-ipv4-neighbor-learning: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-ipv4-neighbor-learning.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_ipv4_neighbor_learning.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-ipv4-neighbor-learning-report.json
