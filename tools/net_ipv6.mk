# Native Ethernet/ICMPv6 over independent e1000 RX and TX ownership.
.PHONY: test-net-ipv6-native test-net-ipv6-qemu test-net-ipv6

test-net-ipv6-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-ipv6-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_ipv6_native.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-ipv6-native-report.json

test-net-ipv6-qemu: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-ipv6-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_ipv6_qemu.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" \
	  --qemu "$(QEMU)" --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-ipv6-qemu-report.json

test-net-ipv6: test-net-ipv6-native test-net-ipv6-qemu
