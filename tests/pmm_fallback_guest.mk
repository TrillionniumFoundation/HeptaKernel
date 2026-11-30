# SPDX-License-Identifier: GPL-2.0-only
# Opt in: make -f tests/pmm_fallback_guest.mk test-pmm-fallback-guest
HEPTA_COMPILER ?= hia-native-compiler
PYTHON ?= python3
QEMU ?= qemu-system-x86_64
COMPILER_SHA := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54
.DEFAULT_GOAL := test-pmm-fallback-guest
.DELETE_ON_ERROR:

build:
	mkdir -p "$@"

.PHONY: check-compiler
check-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") && printf '%s  %s\n' '$(COMPILER_SHA)' "$$compiler" | sha256sum -c -

build/boot-cases.bin: tests/boot-cases.json tools/pack_boot_cases.py | build
	$(PYTHON) tools/pack_boot_cases.py "$<" "$@"

build/kernel.o: src/kernel.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@"
	test -s "$@" && test -z "$$(nm -u "$@")"

define compile-support
build/pmm-fallback-support-$(1).o: src/$(2).hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$$<" > "$$@.raw"
	test -s "$$@.raw" && test -z "$$$$(nm -u "$$@.raw")"
	objcopy --redefine-sym f0=$(3) "$$@.raw" "$$@"
	rm -f "$$@.raw"
endef
$(eval $(call compile-support,e820,e820_region,e820_f0))
$(eval $(call compile-support,arena,arena_router,arena_f0))
$(eval $(call compile-support,owner,owner_binding,owner_f0))
$(eval $(call compile-support,reservations,reservation_gate,reservation_f0))
$(eval $(call compile-support,pte,x86_pte_leaf,pte_f0))
$(eval $(call compile-support,pt_commit,x86_pt_commit,pt_commit_f0))
$(eval $(call compile-support,pf,x86_pf_gate,pf_gate_f0))
$(eval $(call compile-support,idt,x86_idt_gate,idt_gate_f0))
$(eval $(call compile-support,user_gdt,x86_user_gdt,user_gdt_f0))
$(eval $(call compile-support,tss_gdt,x86_tss_gdt,tss_gdt_f0))
$(eval $(call compile-support,tss_state,x86_tss_state,tss_state_f0))
PMM_FALLBACK_SUPPORT := build/pmm-fallback-support-e820.o build/pmm-fallback-support-arena.o build/pmm-fallback-support-owner.o build/pmm-fallback-support-reservations.o build/pmm-fallback-support-pte.o build/pmm-fallback-support-pt_commit.o build/pmm-fallback-support-pf.o build/pmm-fallback-support-idt.o build/pmm-fallback-support-user_gdt.o build/pmm-fallback-support-tss_gdt.o build/pmm-fallback-support-tss_state.o

build/pmm-fallback-observer.S: arch/x86_64/boot.S tests/pmm_fallback_guest.S tests/test_pmm_fallback_guest.py | build
	$(PYTHON) tests/test_pmm_fallback_guest.py prepare-bridge

build/pmm-fallback-observer.o: build/pmm-fallback-observer.S build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pmm-fallback-no-commit.hepta: src/kernel.hepta tests/test_pmm_fallback_guest.py | build
	$(PYTHON) tests/test_pmm_fallback_guest.py prepare-negative

build/pmm-fallback-no-commit.o: build/pmm-fallback-no-commit.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@"
	test -s "$@" && test -z "$$(nm -u "$@")"

build/pmm-fallback-positive.elf: build/pmm-fallback-observer.o build/kernel.o $(PMM_FALLBACK_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $(filter %.o,$^)

build/pmm-fallback-negative.elf: build/pmm-fallback-observer.o build/pmm-fallback-no-commit.o $(PMM_FALLBACK_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $(filter %.o,$^)

build/pmm-fallback-%-multiboot.elf: build/pmm-fallback-%.elf
	objcopy -O elf32-i386 "$<" "$@"

.PHONY: test-pmm-fallback-guest
test-pmm-fallback-guest: build/pmm-fallback-positive-multiboot.elf build/pmm-fallback-negative-multiboot.elf
	$(PYTHON) tests/test_pmm_fallback_guest.py run --qemu "$(QEMU)"
