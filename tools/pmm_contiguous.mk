# Serialized, contiguous physical-page runs over the existing PMM bitmap ABI.
.PHONY: test-pmm-contiguous test-pmm-contiguous-boot

build/pmm-contiguous.o: src/pmm_contiguous.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pmm-contiguous.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/pmm-contiguous.so: build/pmm-contiguous.o
	ld -shared -z noexecstack -o "$@" "$<"

test-pmm-contiguous: | build check-compiler
	@set -eu; out=$$(mktemp -d build/pmm-contiguous-host.XXXXXX); \
	$(PYTHON) tests/test_pmm_contiguous.py --compiler "$(HEPTA_COMPILER)" \
	  --output "$$out/run"; \
	cp "$$out/run/report.json" build/pmm-contiguous-host-report.json

test-pmm-contiguous-boot: | build check-compiler
	@set -eu; out=$$(mktemp -d build/pmm-contiguous-qemu.XXXXXX); \
	$(PYTHON) tests/test_pmm_contiguous_qemu.py --compiler "$(HEPTA_COMPILER)" \
	  --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/pmm-contiguous-boot-report.json

test: test-pmm-contiguous
