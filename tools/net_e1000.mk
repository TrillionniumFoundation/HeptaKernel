# Native HIA register/descriptor ownership and actual NIC DMA observations.
.PHONY: test-net-e1000-native test-net-e1000-qemu test-net-e1000

test-net-e1000-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-e1000-native.XXXXXX); \
	$(PYTHON) -B tests/test_net_e1000_native.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-e1000-native-report.json

test-net-e1000-qemu: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-e1000-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_e1000_qemu.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" \
	  --qemu "$(QEMU)" --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-e1000-qemu-report.json

test-net-e1000: test-net-e1000-native test-net-e1000-qemu
