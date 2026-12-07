# Bounded native HIA passive TCP6 connection owner and actual e1000 evidence.
.PHONY: test-net-tcp6-endpoint-native test-net-tcp6-endpoint

test-net-tcp6-endpoint-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-endpoint-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_endpoint.py --compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-endpoint-native-report.json

test-net-tcp6-endpoint: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-endpoint-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_endpoint.py --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-endpoint-report.json
