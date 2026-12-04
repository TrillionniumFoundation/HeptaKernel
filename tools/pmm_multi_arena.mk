# Native HIA variable-size multi-arena allocation. Included by the root Makefile.
.PHONY: test-pmm-multi-arena test-pmm-multi-arena-boot

build/pmm-multi-arena.o: src/pmm_multi_arena.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pmm-multi.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/pmm-multi-arena.so: build/pmm-multi-arena.o
	ld -shared -z noexecstack -o "$@" "$<"

test-pmm-multi-arena: build/pmm-multi-arena.so build/kernel-host.so
	$(PYTHON) tests/test_pmm_multi_arena.py --library build/pmm-multi-arena.so \
	  --object build/pmm-multi-arena.o --compiler "$(HEPTA_COMPILER)" \
	  --single-arena build/kernel-host.so

test-pmm-multi-arena-boot: build/pmm-multi-arena.o build/e820-region.o
	@set -eu; out=$$(mktemp -d build/pmm-multi-arena-qemu.XXXXXX); \
	$(PYTHON) tests/test_pmm_multi_arena_qemu.py --compiler "$(HEPTA_COMPILER)" \
	  --object build/pmm-multi-arena.o --e820-object build/e820-region.o \
	  --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/pmm-multi-arena-boot-report.json

test: test-pmm-multi-arena
