# Native UDP construction; endpoint and actual guest transport are separate gates.
.PHONY: test-ipv6-udp-build
test-ipv6-udp-build: check-compiler | build
	@set -eu; out=$$(mktemp -d build/ipv6-udp-build.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_ipv6_udp_build.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/ipv6-udp-build-report.json
