# Stateful native TCP6 deadline ownership and retransmission bytes.
.PHONY: test-net-tcp6-retransmit-native
test-net-tcp6-retransmit-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-retransmit-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_retransmit.py --compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-retransmit-native-report.json
