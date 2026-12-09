# Actual CR0/CR4/EFER admission for the bounded native VM publisher.
ifndef HEPTA_ANON_PAGING_MODE_MK
HEPTA_ANON_PAGING_MODE_MK := 1

.PHONY: test-x86-anon-paging-mode
test-x86-anon-paging-mode: | build
	@set -eu; out=$$(mktemp -d build/anon-paging-mode.XXXXXX); \
	$(PYTHON) -B tools/author_pf_demand_zero.py --check; \
	$(PYTHON) -B tests/test_x86_anon_paging_mode.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" \
	  --qemu-binary "$(QEMU_BINARY)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/anon-paging-mode-report.json

endif
