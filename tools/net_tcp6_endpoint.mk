# Bounded native HIA passive TCP6 connection owner and actual e1000 evidence.
.PHONY: test-net-tcp6-endpoint-native test-net-tcp6-endpoint
.PHONY: test-net-tcp6-udp6-trim verify-net-tcp6-udp6-trim

NET_TCP6_UDP6_TRIM_PARENT ?= .upstream/tcp6-trim-parent/src/net_ethernet_tcp6_endpoint.hepta
NET_TCP6_UDP6_TRIM_OUTPUT ?= build/net-tcp6-udp6-trim

test-net-tcp6-udp6-trim: check-compiler | build
	$(PYTHON) -I -S -B tests/test_net_tcp6_udp6_trim_v1.py \
	  --compiler "$(HEPTA_COMPILER)" --parent-source "$(NET_TCP6_UDP6_TRIM_PARENT)" \
	  --output "$(NET_TCP6_UDP6_TRIM_OUTPUT)"

verify-net-tcp6-udp6-trim:
	$(PYTHON) -I -S -B tests/test_net_tcp6_udp6_trim_v1.py \
	  --verify-report "$(NET_TCP6_UDP6_TRIM_OUTPUT)/report.json"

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
