# Direct native HIA ARP replies through the existing independent e1000 queues.
.PHONY: test-net-arp-native test-net-arp

test-net-arp-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-arp-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_arp.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-arp-native-report.json

test-net-arp: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-arp-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_arp.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-arp-report.json
