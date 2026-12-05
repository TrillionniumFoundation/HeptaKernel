# Direct native HIA IPv4 UDP echo replies through the existing independent e1000 queues.
.PHONY: test-net-udp-native test-net-udp

test-net-udp-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp-native-report.json

test-net-udp: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-udp-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_udp.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-udp-report.json
