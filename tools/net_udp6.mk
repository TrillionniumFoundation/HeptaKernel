# Native HIA Ethernet/IPv6 UDP echo with independent host and device oracles.
.PHONY: test-net-udp6-native test-net-udp6

test-net-udp6-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp6-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp6.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp6-native-report.json

test-net-udp6: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp6-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp6.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp6-report.json
