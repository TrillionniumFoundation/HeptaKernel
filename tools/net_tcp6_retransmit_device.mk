# Native bounded TCP6 recovery through actual PIT0 time and e1000 DMA.
.PHONY: test-net-tcp6-retransmit-device test-net-tcp6-retransmit-clock-retry

test-net-tcp6-retransmit-device: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-retransmit-device.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_retransmit_qemu.py \
	  --compiler "$(HEPTA_COMPILER)" --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" \
	  --output "$$out/transport"; \
	$(PYTHON) -I -S -B tests/test_net_tcp6_retransmit_clock_retry.py \
	  --compiler "$(HEPTA_COMPILER)" --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" \
	  --output "$$out/clock-retry"; \
	cp "$$out/transport/report.json" build/net-tcp6-retransmit-device-report.json; \
	cp "$$out/clock-retry/report.json" build/net-tcp6-retransmit-clock-retry-report.json

test-net-tcp6-retransmit-clock-retry: check-compiler | build
	@set -eu; out=$$(mktemp -d build/net-tcp6-retransmit-clock-retry.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_net_tcp6_retransmit_clock_retry.py \
	  --compiler "$(HEPTA_COMPILER)" --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/net-tcp6-retransmit-clock-retry-report.json
