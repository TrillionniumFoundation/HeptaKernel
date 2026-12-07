# Bounded native HIA passive TCP6 connection owner and actual e1000 evidence.
.PHONY: test-net-tcp6-native test-net-tcp6

test-net-tcp6-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6.py --compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-native-report.json

test-net-tcp6: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-qemu.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_qemu.py --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-report.json
