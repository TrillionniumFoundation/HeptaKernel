# Native HIA IPv6 UDP atomic fragments, packet oracle and real e1000 delivery.
.PHONY: test-net-udp6-atomic-native test-net-udp6-atomic

test-net-udp6-atomic-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp6-atomic-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp6_atomic.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp6-atomic-native-report.json

test-net-udp6-atomic: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp6-atomic-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp6_atomic.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp6-atomic-report.json
