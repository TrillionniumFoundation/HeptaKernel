# Native HIA discovery and initialization of the variable-size PMM arena table.
.PHONY: test-pmm-multi-init test-pmm-multi-init-boot

build/pmm-multi-init.o: src/pmm_multi_init.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pmm-init.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/pmm-multi-init.so: build/pmm-multi-init.o
	ld -shared -z noexecstack -o "$@" "$<"

test-pmm-multi-init: build/pmm-multi-init.so build/pmm-multi-arena.so
	$(PYTHON) tests/test_pmm_multi_init.py --library build/pmm-multi-init.so \
	  --allocator build/pmm-multi-arena.so --object build/pmm-multi-init.o \
	  --compiler "$(HEPTA_COMPILER)"

test-pmm-multi-init-boot: build/pmm-multi-init.o build/pmm-multi-arena.o build/e820-region.o build/multiboot-mmap.o
	@set -eu; out=$$(mktemp -d build/pmm-multi-init-qemu.XXXXXX); \
	$(PYTHON) tests/test_pmm_multi_init_qemu.py --compiler "$(HEPTA_COMPILER)" \
	  --object build/pmm-multi-init.o --allocator-object build/pmm-multi-arena.o \
	  --e820-object build/e820-region.o --mmap-object build/multiboot-mmap.o \
	  --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/pmm-multi-init-boot-report.json

test: test-pmm-multi-init
