# Conservative completed PIT0 epochs beside the actual e1000 legacy interrupt.
NET_PIT_CLOCK_OUTPUT ?= build/net-pit-clock

.PHONY: test-net-pit-clock
test-net-pit-clock:
	$(PYTHON) -B tests/test_net_pit_clock.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --core-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --qemu-binary "$(if $(QEMU_BINARY),$(QEMU_BINARY),$(QEMU))" --output "$(NET_PIT_CLOCK_OUTPUT)"
