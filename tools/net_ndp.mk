# Native owned-address Neighbor Solicitation/Advertisement and typed MTA setup.
.PHONY: test-net-ndp-native test-net-ndp
test-net-ndp-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-ndp-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_ndp.py --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-ndp-native-report.json

test-net-ndp: test-net-ndp-native
	@set -eu; out=$$(mktemp -d build/net-ndp-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_ndp_qemu.py --core-compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-ndp-report.json
