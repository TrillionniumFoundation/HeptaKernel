# Native HIA variable-width Multiboot map record canonicalization.
.PHONY: test-multiboot-mmap test-multiboot-mmap-boot

build/multiboot-mmap.o: src/multiboot_mmap.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.multiboot-mmap.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/multiboot-mmap.so: build/multiboot-mmap.o
	ld -shared -z noexecstack -o "$@" "$<"

test-multiboot-mmap: build/multiboot-mmap.so build/pmm-multi-init.so
	$(PYTHON) tests/test_multiboot_mmap.py --library build/multiboot-mmap.so \
	  --initializer build/pmm-multi-init.so --object build/multiboot-mmap.o \
	  --compiler "$(HEPTA_COMPILER)"

test-multiboot-mmap-boot: test-pmm-multi-init-boot
	cp build/pmm-multi-init-boot-report.json build/multiboot-mmap-boot-report.json

test: test-multiboot-mmap
