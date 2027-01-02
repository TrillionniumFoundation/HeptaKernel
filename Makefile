SHELL := /bin/sh
.DEFAULT_GOAL := all
HEPTA_COMPILER ?= hia-native-compiler
QEMU ?= qemu-system-x86_64
PYTHON ?= python3
COMPILER_SHA256 := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54

# Publish host ELF artifacts only after the complete producer succeeds. A failed
# retry preserves the previous artifact and its timestamp, so make retries it.
# The temporary output shares the destination filesystem for an atomic rename.
define HIA_PUBLISH_OBJECT
@set -eu; tmp=$$(mktemp "$(@D)/.$(@F).XXXXXX"); \
trap 'rm -f "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
$(1); test -s "$$tmp"; objdump -f -s "$$tmp" >/dev/null; \
mv -f -- "$$tmp" "$@"
endef

include tools/hia_kernel_bootstrap.mk
include tools/vfs_fcntl.mk
include tools/virtio_blk_legacy.mk
include tools/virtio_blk_flush.mk
include tools/virtio_blk_access.mk
include tools/ext2_readonly.mk
include tools/ext2_virtio.mk
include tools/ext2_exec.mk
include tools/ext2_vfs.mk
include tools/ext2_indirect.mk
include tools/ext2_vfs_syscall.mk
include tools/ext2_vfs_bridge.mk
include tools/elf64_load_metadata.mk
include tools/ext2_vfs_disk_exec.mk
include tools/disk_boot_memory.mk
include tools/disk_init_runtime.mk
include tools/hia_production_boot_v1.mk
include tools/hia_production_boot_v2.mk
include tools/hia_production_boot_v3.mk
include tools/disk_init_getcwd_owned_current_runtime.mk
include tools/disk_init_getcwd_owned_current_readonly.mk
include tools/disk_init_getcwd_owned_current_fstat.mk
include tools/disk_init_getcwd_owned_current_pio.mk
include tools/disk_init_getcwd_owned_current_stat.mk
include tools/vfs_path_stat_root.mk
include tools/vfs_frame_path_stat_root.mk
include tools/disk_init_path_stat_root_successor.mk
include tools/disk_init_path_stat_root_current.mk
include tools/disk_init_path_stat_root_current_boot_stack.mk
include tools/disk_init_path_stat_root_current_owned_open.mk
include tools/disk_init_path_stat_root_current_pio.mk
include tools/disk_init_path_stat_root_current_stack_controls.mk
include tools/uname64.mk
include tools/uname64_initial_v1.mk
include tools/disk_init_uname_frame_v1.mk
include tools/disk_init_uname_owned_runtime_v1.mk
include tools/uname64_guest_v1.mk
include tools/brk_components.mk
include tools/vm_views.mk
include tools/crypto.mk

.PHONY: test-page-zero test-cr3-root-hw test-x86-cr3-root test-x86-tlb-plan test-pt-downgrade-single-byte test-x86-pt-user-revoke test-pt-report-isolation test-x86-pt-nx-protect test-x86-pt-write-protect test-x86-pt-revoke test-x86-access-gate test-x86-walk4-physical test-x86-walk4-auto test-x86-walk4-huge test-x86-walk4-indexed test-x86-cr3-gate test-cr3-hw test-x86-upper-user all check-compiler test test-x86-pde-2m test-x86-pdpt-1g test-native test-boot test-guard-pages test-memory-map test-arenas test-owner-binding test-reservations test-x86-pte test-x86-pt-commit test-x86-pt-revoke test-x86-pf-gate test-x86-idt test-x86-user-gdt test-x86-tss-gdt test-x86-tss-state test-closure test-linux-inventory record-build full-acceptance clean

.PHONY: foundation
all: production-kernel-v3

foundation: build/kernel-multiboot.elf

build:
	mkdir -p build

check-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") || { echo 'Set HEPTA_COMPILER to the pinned compiler; see docs/build.md.' >&2; exit 1; }; \
	printf '%s  %s\n' '$(COMPILER_SHA256)' "$$compiler" | sha256sum -c -

build/kernel.o: src/kernel.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.kernel.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/kernel-host.so: build/kernel.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/boot-cases.bin: tests/boot-cases.json tools/pack_boot_cases.py | build
	$(PYTHON) tools/pack_boot_cases.py "$<" "$@"

build/boot.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/e820-boot.o: build/e820-region.o
	objcopy --redefine-sym f0=e820_f0 "$<" "$@"

# Retain exact HIA machine code while exposing its separate boot ABI symbol.
build/arena-boot.o: build/arena-router.o
	objcopy --redefine-sym f0=arena_f0 "$<" "$@"

# Native HIA descriptor/PMM state identity binding; no non-HIA implementation.
build/owner-binding.o: src/owner_binding.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.owner-binding.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/owner-binding.so: build/owner-binding.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/owner-boot.o: build/owner-binding.o
	objcopy --redefine-sym f0=owner_f0 "$<" "$@"

# Preserve true native HIA reservation bytecode under a unique boot symbol.
build/reservation-boot.o: build/reservation-gate.o
	objcopy --redefine-sym f0=reservation_f0 "$<" "$@"

# Native HIA writes exactly one leaf in an exclusive caller-owned 4KiB table.
build/x86-pt-commit.o: src/x86_pt_commit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-commit.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-commit.so: build/x86-pt-commit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/pt-commit-boot.o: build/x86-pt-commit.o
	objcopy --redefine-sym f0=pt_commit_f0 "$<" "$@"

test-x86-pt-commit: build/x86-pt-commit.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_pt_commit.py build/x86-pt-commit.so
	$(PYTHON) tests/test_x86_pt_commit.py build/e820-allow-all.so --expect-unsafe

# Native HIA classifier for hardware-captured #PF records; the CPU exception
# entry and CRx/MSR sampling remain non-HIA until upstream backend support.
build/x86-pf-gate.o: src/x86_pf_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pf-gate.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pf-gate.so: build/x86-pf-gate.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/pf-gate-boot.o: build/x86-pf-gate.o
	objcopy --redefine-sym f0=pf_gate_f0 "$<" "$@"


test-x86-pf-gate: build/x86-pf-gate.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_pf_gate.py build/x86-pf-gate.so
	$(PYTHON) tests/test_x86_pf_gate.py build/e820-allow-all.so --expect-unsafe


# HIA native, single-owner IDT descriptor installer (no privileged LIDT yet).
build/x86-idt.o: src/x86_idt_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-idt.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-idt.so: build/x86-idt.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/idt-gate-boot.o: build/x86-idt.o
	objcopy --redefine-sym f0=idt_gate_f0 "$<" "$@"

test-x86-idt: build/x86-idt.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_idt_gate.py build/x86-idt.so
	$(PYTHON) tests/test_x86_idt_gate.py build/e820-allow-all.so --expect-unsafe


# Native HIA 64-bit TSS descriptor writes the reserved selector 0x20 GDT pair.
build/x86-tss-gdt.o: src/x86_tss_gdt.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-tss-gdt.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-tss-gdt.so: build/x86-tss-gdt.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/tss-gdt-boot.o: build/x86-tss-gdt.o
	objcopy --redefine-sym f0=tss_gdt_f0 "$<" "$@"

test-x86-tss-gdt: build/x86-tss-gdt.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_tss_gdt.py build/x86-tss-gdt.so
	$(PYTHON) tests/test_x86_tss_gdt.py build/e820-allow-all.so --expect-unsafe

# HIA native CPL3 segment descriptors for the active 64-byte GDT.
build/x86-user-gdt.o: src/x86_user_gdt.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-user-gdt.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-user-gdt.so: build/x86-user-gdt.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/user-gdt-boot.o: build/x86-user-gdt.o
	objcopy --redefine-sym f0=user_gdt_f0 "$<" "$@"

test-x86-user-gdt: build/x86-user-gdt.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_user_gdt.py build/x86-user-gdt.so
	$(PYTHON) tests/test_x86_user_gdt.py build/e820-allow-all.so --expect-unsafe


# Genuine HIA Core v8 native admission of a narrow, caller-supplied single-page
# IRQ/PTE/INVLPG effect sequence. No privileged instruction is emitted.
build/x86-tlb-plan.o: src/x86_tlb_plan.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-tlb-plan.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	set +e; "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; status=$$?; set -e; \
	if test "$$status" -ne 0; then echo "native HIA tlb-plan compiler exit status=$$status (2=invalid source, 3=capacity)" >&2; exit "$$status"; fi; \
	if ! test -s "$$tmp"; then echo "native HIA tlb-plan emitted empty object" >&2; exit 1; fi; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-tlb-plan.so: build/x86-tlb-plan.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-tlb-plan-unsafe.o: tests/negative/x86_tlb_plan_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/x86-tlb-plan-unsafe.so: build/x86-tlb-plan-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-tlb-plan: build/x86-tlb-plan.so build/x86-tlb-plan-unsafe.so
	@set -eu; tmp=$$(mktemp build/.tlb-byte-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_tlb_plan.hepta > "$$tmp"; \
	cmp "$$tmp" build/x86-tlb-plan.o
	$(PYTHON) tests/test_x86_tlb_plan.py build/x86-tlb-plan.so
	$(PYTHON) tests/test_x86_tlb_plan.py build/x86-tlb-plan-unsafe.so --expect-unsafe

# Real HIA Core v8 2 MiB huge PDE admission, distinct from the 4 KiB PTE writer.
build/x86-pde-2m.o: src/x86_pde_2m.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pde-2m.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pde-2m.so: build/x86-pde-2m.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/pde-2m-boot.o: build/x86-pde-2m.o
	objcopy --redefine-sym f0=pde_2m_f0 "$<" "$@"

test-x86-pde-2m: build/x86-pde-2m.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_pde_2m.py build/x86-pde-2m.so
	$(PYTHON) tests/test_x86_pde_2m.py build/e820-allow-all.so --expect-unsafe

# Native HIA Core v8 1 GiB PDPTE writer (CPUID PDPE1GB required).
# This is a quiescent single-owner table update, not an atomic operation.
build/x86-pdpt-1g.o: src/x86_pdpt_1g.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pdpt-1g.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pdpt-1g.so: build/x86-pdpt-1g.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pdpt-1g: build/x86-pdpt-1g.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_pdpt_1g.py build/x86-pdpt-1g.so
	$(PYTHON) tests/test_x86_pdpt_1g.py build/e820-allow-all.so --expect-unsafe

# A deliberately stale expected IST1 must fail before HIA GDT and LTR.
build/boot-tss-state-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_TSS_STATE_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/tss-state-conflict-multiboot.elf: build/boot-tss-state-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/tss-state-conflict.elf build/boot-tss-state-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/tss-state-conflict.elf "$@"


# Isolated CPL3->CPL0 RSP0 hardware test; all privileged instructions remain
# the explicit GNU assembly observer, never disguised as a HIA backend.
build/boot-ring3-rsp0.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_RSP0_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

# Failure injection must be rejected by the genuine HIA huge-page writer.
build/boot-ring3-pde-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_RING3_PDE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-ring3-rsp0-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_RSP0_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/ring3-rsp0-multiboot.elf: build/boot-ring3-rsp0.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/ring3-rsp0.elf build/boot-ring3-rsp0.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o
	objcopy -O elf32-i386 build/ring3-rsp0.elf "$@"

# Hardware CPL3 observation of genuine HIA 4KiB U/S downgrade.
# Privileged IRETQ/INVLPG/IDT remain explicit NON-HIA test-only operations.
build/pt-us-boot.o: build/x86-pt-user-revoke.o
	objcopy --redefine-sym f0=pt_us_f0 "$<" "$@"

build/boot-us-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_US_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/us-fault-multiboot.elf: build/boot-us-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/us-fault.elf build/boot-us-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o
	objcopy -O elf32-i386 build/us-fault.elf "$@"

build/boot-us-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_US_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/us-stale-multiboot.elf: build/boot-us-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/us-stale.elf build/boot-us-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o
	objcopy -O elf32-i386 build/us-stale.elf "$@"

build/boot-us-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_US_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/us-bypass-multiboot.elf: build/boot-us-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/us-bypass.elf build/boot-us-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/pt-us-boot.o
	objcopy -O elf32-i386 build/us-bypass.elf "$@"


build/ring3-pde-stale-multiboot.elf: build/boot-ring3-pde-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/ring3-pde-stale.elf build/boot-ring3-pde-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o
	objcopy -O elf32-i386 build/ring3-pde-stale.elf "$@"

build/ring3-rsp0-decoy-multiboot.elf: build/boot-ring3-rsp0-decoy.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/ring3-rsp0-decoy.elf build/boot-ring3-rsp0-decoy.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o
	objcopy -O elf32-i386 build/ring3-rsp0-decoy.elf "$@"

# Deliberately stale RSP0 refuses the complete native HIA TSS transaction before LTR.
build/boot-tss-rsp0-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_TSS_RSP0_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/tss-rsp0-conflict-multiboot.elf: build/boot-tss-rsp0-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/tss-rsp0-conflict.elf build/boot-tss-rsp0-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/tss-rsp0-conflict.elf "$@"

build/boot-user-gdt-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_USER_GDT_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/user-gdt-conflict-multiboot.elf: build/boot-user-gdt-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/user-gdt-conflict.elf build/boot-user-gdt-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/user-gdt-conflict.elf "$@"

build/boot-tss-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_TSS_GDT_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/tss-conflict-multiboot.elf: build/boot-tss-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/tss-conflict.elf build/boot-tss-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/tss-conflict.elf "$@"

# Exact HIA page-entry encoding under its own x86-64 boot symbol.
build/pte-boot.o: build/x86-pte.o
	objcopy --redefine-sym f0=pte_f0 "$<" "$@"

# Real hardware NX fetch must raise #PF(P=1, I/D=1) at the HIA NX leaf.
# A separate mutation clears only the installed NX bit to prove the fetch
# can execute; the bypass can never pass via a generic exception handler.
build/boot-idt-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_IDT_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/idt-conflict-multiboot.elf: build/boot-idt-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/idt-conflict.elf build/boot-idt-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/idt-conflict.elf "$@"

build/boot-nx-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_NX_FETCH=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-nx-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_NX_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/nx-fault-multiboot.elf: build/boot-nx-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/nx-fault.elf build/boot-nx-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/nx-fault.elf "$@"

build/nx-bypass-multiboot.elf: build/boot-nx-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/nx-bypass.elf build/boot-nx-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/nx-bypass.elf "$@"


# A genuine NX hardware fault with a deliberately corrupted captured record
# must be rejected by the HIA-native gate instead of accepted by the stub.
build/boot-pf-corrupt.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_NX_FETCH=1 -DHEPTAKERNEL_TEST_PF_RECORD_CORRUPT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pf-corrupt-multiboot.elf: build/boot-pf-corrupt.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pf-corrupt.elf build/boot-pf-corrupt.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/pf-corrupt.elf "$@"

# Deliberately stale expected old PTE: genuine native HIA must reject before
# any page-table update or CR3 reload.
build/boot-pt-commit-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_COMMIT_CONFLICT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-commit-conflict-multiboot.elf: build/boot-pt-commit-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-commit-conflict.elf build/boot-pt-commit-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/pt-commit-conflict.elf "$@"

# Supervisor CR0.WP enforces a native HIA read-only PTE; the unsafe
# counterpart mutates RW after verifying the original HIA PTE result.
build/boot-wp-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_WP_STORE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-wp-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_WP_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/wp-fault-multiboot.elf: build/boot-wp-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/wp-fault.elf build/boot-wp-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/wp-fault.elf "$@"

build/wp-bypass-multiboot.elf: build/boot-wp-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/wp-bypass.elf build/boot-wp-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/wp-bypass.elf "$@"

build/boot-pte-unsafe.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_INJECT_PTE_UNSAFE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pte-unsafe-multiboot.elf: build/boot-pte-unsafe.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pte-unsafe.elf build/boot-pte-unsafe.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/pte-unsafe.elf "$@"

# Deliberately dishonest *native HIA* bypass for negative controls.
build/reservation-unsafe-boot.o: build/e820-allow-all.o
	objcopy --redefine-sym f0=reservation_f0 "$<" "$@"

build/boot-reservation-conflict.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_INJECT_PROTECTED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/reservation-conflict-multiboot.elf: build/boot-reservation-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/reservation-conflict.elf build/boot-reservation-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/reservation-conflict.elf "$@"

build/reservation-bypass-multiboot.elf: build/boot-reservation-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-unsafe-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/reservation-bypass.elf build/boot-reservation-conflict.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-unsafe-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/reservation-bypass.elf "$@"

# Independent test-only mutation of the state-pointer ownership bridge.
# It creates a false alias after the genuine HIA router has selected zone B.
build/boot-owner-alias.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ALIAS_OWNER_STATE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/owner-alias-multiboot.elf: build/boot-owner-alias.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/owner-alias.elf build/boot-owner-alias.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/owner-alias.elf "$@"

# Deliberately dishonest HIA router for an end-to-end QEMU negative control.
build/arena-unsafe-boot.o: build/e820-allow-all.o
	objcopy --redefine-sym f0=arena_f0 "$<" "$@"

# Fault-injected boot observer is ONLY for negative-control images.
build/boot-reserved.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_INJECT_RESERVED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

# Test-only firmware conflict: enabled type-1 RAM with persistent attribute.
build/boot-persistent.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_INJECT_NONVOLATILE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/e820-unsafe-boot.o: build/e820-allow-all.o
	objcopy --redefine-sym f0=e820_f0 "$<" "$@"

build/e820-reserved-multiboot.elf: build/boot-reserved.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/e820-reserved.elf build/boot-reserved.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/e820-reserved.elf "$@"

build/e820-bypass-multiboot.elf: build/boot-reserved.o build/kernel.o build/e820-unsafe-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/e820-bypass.elf build/boot-reserved.o build/kernel.o build/e820-unsafe-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/e820-bypass.elf "$@"

build/e820-persistent-multiboot.elf: build/boot-persistent.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/e820-persistent.elf build/boot-persistent.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/e820-persistent.elf "$@"

build/e820-persistent-bypass-multiboot.elf: build/boot-persistent.o build/kernel.o build/e820-unsafe-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/e820-persistent-bypass.elf build/boot-persistent.o build/kernel.o build/e820-unsafe-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/e820-persistent-bypass.elf "$@"

build/arena-bypass-multiboot.elf: build/boot.o build/kernel.o build/e820-boot.o build/arena-unsafe-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/arena-bypass.elf build/boot.o build/kernel.o build/e820-boot.o build/arena-unsafe-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/arena-bypass.elf "$@"

build/kernel.elf: build/boot.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld Makefile
	@set -eu; tmp=$$(mktemp build/.kernel-link.XXXXXX); trap 'rm -f "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$$tmp" build/boot.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o; test -s "$$tmp"; mv "$$tmp" "$@"

build/kernel-multiboot.elf: build/kernel.elf Makefile
	@set -eu; tmp=$$(mktemp build/.kernel-multiboot.XXXXXX); trap 'rm -f "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	objcopy -O elf32-i386 "$<" "$$tmp"; test -s "$$tmp"; mv "$$tmp" "$@"

test-native: build/kernel-host.so
	timeout 90 $(PYTHON) tests/test_native.py build/kernel-host.so

build/%.o: tests/negative/%.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.negative.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/%-multiboot.elf: build/%.o build/boot.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/$*.elf build/boot.o build/$*.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
	objcopy -O elf32-i386 build/$*.elf "$@"


# Genuine HIA 2MiB PDE removal after a real memory access; privileged
# INVLPG/IDT/#PF observation remains in the NON-HIA boot bridge.
build/boot-pde-2m-unmap-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDE_2M_UNMAP_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pde-2m-unmap-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDE_2M_UNMAP_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pde-2m-unmap-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDE_2M_UNMAP_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

.SECONDARY: build/pde-2m-unmap-fault.elf build/pde-2m-unmap-stale.elf build/pde-2m-unmap-bypass.elf

PDE_2M_UNMAP_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o

build/pde-2m-unmap-%.elf: build/boot-pde-2m-unmap-%.o $(PDE_2M_UNMAP_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(PDE_2M_UNMAP_SUPPORT)

build/pde-2m-unmap-%-multiboot.elf: build/pde-2m-unmap-%.elf
	objcopy -O elf32-i386 "$<" "$@"

# HIA-native L3 1GiB leaf in three isolated real-MMU experiments.
# QEMU/CPUID/CR3 are explicit NON-HIA test bridges; no Linux capability claim.
build/pdpt-1g-boot.o: build/x86-pdpt-1g.o
	objcopy --redefine-sym f0=pdpt_1g_f0 "$<" "$@"

build/boot-pdpt-1g-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pdpt-1g-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pdpt-1g-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

# Isolated HIA 1GiB remove-after-hardware-access: #PF, stale old, bypass.
# The privileged exception/INVLPG mechanism is expressly NON-HIA.
build/boot-pdpt-1g-unmap-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_UNMAP_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pdpt-1g-unmap-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_UNMAP_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pdpt-1g-unmap-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PDPT_1G_UNMAP_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

.SECONDARY: build/pdpt-1g-hw.elf build/pdpt-1g-stale.elf build/pdpt-1g-decoy.elf build/pdpt-1g-unmap-fault.elf build/pdpt-1g-unmap-stale.elf build/pdpt-1g-unmap-bypass.elf

PDPT_1G_BOOT_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pdpt-1g-boot.o

build/pdpt-1g-%.elf: build/boot-pdpt-1g-%.o $(PDPT_1G_BOOT_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(PDPT_1G_BOOT_SUPPORT)

build/pdpt-1g-%-multiboot.elf: build/pdpt-1g-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-boot: test-elf64-page-plan-hw test-elf64-page-hw test-pmm-bitmap-hw test-cow-frame-binding-hw test-cow-integrated-hw test-cow-pte-hw test-cow-split-hw test-cow-refcount-hw test-page-copy-hw test-page-zero-hw build/pde-2m-unmap-fault-multiboot.elf build/pde-2m-unmap-stale-multiboot.elf build/pde-2m-unmap-bypass-multiboot.elf build/pdpt-1g-unmap-fault-multiboot.elf build/pdpt-1g-unmap-stale-multiboot.elf build/pdpt-1g-unmap-bypass-multiboot.elf build/pdpt-1g-hw-multiboot.elf build/pdpt-1g-stale-multiboot.elf build/pdpt-1g-decoy-multiboot.elf build/us-fault-multiboot.elf build/us-stale-multiboot.elf build/us-bypass-multiboot.elf build/pt-nx-fault-multiboot.elf build/pt-nx-stale-multiboot.elf build/pt-nx-bypass-multiboot.elf build/pt-protect-fault-multiboot.elf build/pt-protect-stale-multiboot.elf build/pt-protect-bypass-multiboot.elf build/pt-revoke-fault-multiboot.elf build/pt-revoke-stale-multiboot.elf build/pt-revoke-bypass-multiboot.elf build/ring3-upper-stale-multiboot.elf build/user-gdt-conflict-multiboot.elf build/ring3-rsp0-multiboot.elf build/ring3-rsp0-decoy-multiboot.elf build/tss-rsp0-conflict-multiboot.elf build/tss-state-conflict-multiboot.elf build/tss-conflict-multiboot.elf build/idt-conflict-multiboot.elf build/pf-corrupt-multiboot.elf build/pt-commit-conflict-multiboot.elf build/wp-fault-multiboot.elf build/wp-bypass-multiboot.elf build/nx-fault-multiboot.elf build/nx-bypass-multiboot.elf build/pte-unsafe-multiboot.elf build/reservation-conflict-multiboot.elf build/reservation-bypass-multiboot.elf build/owner-alias-multiboot.elf build/arena-bypass-multiboot.elf build/kernel-multiboot.elf build/success_stub-multiboot.elf build/bounds_trap-multiboot.elf build/e820-reserved-multiboot.elf build/e820-bypass-multiboot.elf build/e820-persistent-multiboot.elf build/e820-persistent-bypass-multiboot.elf build/ring3-pde-stale-multiboot.elf test-cr3-hw
	$(PYTHON) tests/test_boot.py --qemu "$(QEMU)"

test-guard-pages: build/kernel-host.so
	timeout 30 $(PYTHON) tests/test_guard_pages.py build/kernel-host.so

# The E820 source is independently compiled and its exact machine code
# is linked into the QEMU kernel under the distinct e820_f0 symbol.
build/e820-region.o: src/e820_region.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.e820-region.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/e820-region.so: build/e820-region.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/e820-allow-all.o: tests/negative/e820_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.e820-negative.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/e820-allow-all.so: build/e820-allow-all.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-memory-map: build/e820-region.so build/e820-allow-all.so
	timeout 60 $(PYTHON) tests/test_e820_region.py build/e820-region.so
	$(PYTHON) tests/test_e820_region.py build/e820-allow-all.so --expect-unsafe

# Bounded read-only HIA arena geometry and ownership routing.
build/arena-router.o: src/arena_router.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.arena-router.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/arena-router.so: build/arena-router.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-arenas: build/arena-router.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_arena_router.py build/arena-router.so
	$(PYTHON) tests/test_arena_router.py build/e820-allow-all.so --expect-unsafe

# Genuine PMM INIT feeds a separately compiled HIA descriptor/state gate.
test-owner-binding: build/owner-binding.so build/kernel-host.so build/e820-allow-all.so
	$(PYTHON) tests/test_owner_binding_capabilities.py "$(HEPTA_COMPILER)"
	timeout 90 $(PYTHON) tests/test_owner_binding.py build/owner-binding.so build/kernel-host.so
	$(PYTHON) tests/test_owner_binding.py build/e820-allow-all.so build/kernel-host.so --expect-unsafe

# An independent native HIA suffix-reservation precondition; no assembly stub.
build/reservation-gate.o: src/reservation_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.reservation.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/reservation-gate.so: build/reservation-gate.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-reservations: build/reservation-gate.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_reservation_gate.py build/reservation-gate.so
	$(PYTHON) tests/test_reservation_gate.py build/e820-allow-all.so --expect-unsafe


# Native HIA TSS RSP0/IST1/IOPB transactional provisioning, prior to privileged LTR.
build/x86-tss-state.o: src/x86_tss_state.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-tss-state.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-tss-state.so: build/x86-tss-state.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/tss-state-boot.o: build/x86-tss-state.o
	objcopy --redefine-sym f0=tss_state_f0 "$<" "$@"

test-x86-tss-state: build/x86-tss-state.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_tss_state.py build/x86-tss-state.so
	$(PYTHON) tests/test_x86_tss_state.py build/e820-allow-all.so --expect-unsafe

# Genuine HIA 4KiB x86-64 PTE policy encoder; native tests, not MMU activation.
build/x86-pte.o: src/x86_pte_leaf.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pte.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pte.so: build/x86-pte.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pte: build/x86-pte.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_pte_leaf.py build/x86-pte.so
	$(PYTHON) tests/test_x86_pte_leaf.py build/e820-allow-all.so --expect-unsafe

# The recorder validates hardware results written by test-boot. A real
# dependency prevents an early read of boot-report.json in make -j test.
record-build: test-boot build/pde-2m-unmap-fault-multiboot.elf build/pde-2m-unmap-stale-multiboot.elf build/pde-2m-unmap-bypass-multiboot.elf build/us-fault-multiboot.elf build/us-stale-multiboot.elf build/us-bypass-multiboot.elf build/x86-pt-user-revoke.so build/x86-pt-user-revoke.o build/pt-nx-fault-multiboot.elf build/pt-nx-stale-multiboot.elf build/pt-nx-bypass-multiboot.elf build/pt-nx-boot.o build/x86-pt-nx-protect.so build/x86-pt-nx-protect.o build/pt-protect-boot.o build/pt-protect-fault-multiboot.elf build/pt-protect-stale-multiboot.elf build/pt-protect-bypass-multiboot.elf build/x86-pt-write-protect.so build/x86-pt-write-protect.o build/pt-revoke-boot.o build/pt-revoke-fault-multiboot.elf build/pt-revoke-stale-multiboot.elf build/pt-revoke-bypass-multiboot.elf build/upper-user-boot.o build/ring3-upper-stale-multiboot.elf build/x86-upper-user.so build/x86-user-gdt.so build/user-gdt-boot.o build/boot-user-gdt-conflict.o build/user-gdt-conflict-multiboot.elf build/boot-ring3-rsp0.o build/boot-ring3-rsp0-decoy.o build/ring3-rsp0-multiboot.elf build/ring3-rsp0-decoy-multiboot.elf build/boot-tss-rsp0-conflict.o build/tss-rsp0-conflict-multiboot.elf build/boot-tss-state-conflict.o build/tss-state-conflict-multiboot.elf build/boot-tss-conflict.o build/tss-conflict-multiboot.elf build/x86-tss-gdt.so build/boot-idt-conflict.o build/idt-conflict-multiboot.elf build/idt-gate-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/x86-idt.so build/pf-corrupt-multiboot.elf build/boot-pf-corrupt.o build/x86-pf-gate.so build/pf-gate-boot.o build/pt-commit-conflict-multiboot.elf build/x86-pt-commit.so build/wp-fault-multiboot.elf build/wp-bypass-multiboot.elf build/nx-fault-multiboot.elf build/nx-bypass-multiboot.elf build/pte-unsafe-multiboot.elf build/pte-boot.o build/pt-commit-boot.o build/x86-pte.so build/reservation-conflict-multiboot.elf build/reservation-bypass-multiboot.elf build/reservation-gate.so build/owner-binding.so build/owner-boot.o build/owner-alias-multiboot.elf build/arena-bypass-multiboot.elf build/arena-router.so build/kernel-host.so build/kernel-multiboot.elf build/e820-reserved-multiboot.elf build/e820-bypass-multiboot.elf build/e820-persistent-multiboot.elf build/e820-persistent-bypass-multiboot.elf build/x86-pde-2m.o build/x86-pde-2m.so build/x86-pdpt-1g.o build/x86-pdpt-1g.so build/pde-2m-boot.o build/boot-ring3-pde-stale.o build/ring3-pde-stale-multiboot.elf
	$(PYTHON) tools/record_build.py --compiler "$(HEPTA_COMPILER)"

# Check that both independent native oracles published non-overlapping,
# exact-source and exact-library-bound evidence (including hostile reports).
test-pt-report-isolation: test-x86-pt-nx-protect test-x86-pt-write-protect
	$(PYTHON) tests/test_pt_downgrade_report_isolation.py

# Guard against live leaf permission changes writing eight PTE bytes.
# Native differential oracles and QEMU hardware cases remain independently required.
test-pt-downgrade-single-byte:
	$(PYTHON) -m unittest tests.test_pt_downgrade_single_byte -v

test-closure:
	$(PYTHON) tests/test_closure.py

test-linux-inventory:
	$(PYTHON) tests/test_linux_inventory.py
	$(PYTHON) tests/test_linux_inventory_symlinks.py
	$(PYTHON) tests/test_linux_x86_syscall_matrix.py
	$(PYTHON) tests/test_linux_x86_ia32_syscall_matrix.py
	$(PYTHON) tests/test_linux_kconfig_relations.py
	$(PYTHON) tests/test_linux_kconfig_scoped.py
	$(PYTHON) tests/test_linux_kconfig_scope_oracle.py
	$(PYTHON) tests/test_linux_kconfig_include_targets.py

test: test-x86-shadow-frame-admit test-x86-pt-pair test-elf64-snapshot test-elf64-page-plan-hw test-elf64-page-hw test-elf64-page-plan test-elf64-page-fill test-elf64-load-segments test-elf64-exec-admit test-pmm-bitmap-integrity test-cow-frame-binding test-cow-abort-pte-guarded test-cow-abort test-cow-pte-swap test-cow-split test-cow-refcount test-page-copy test-page-zero test-cr3-root-hw test-x86-cr3-root test-x86-tlb-plan test-pt-downgrade-single-byte test-x86-pt-user-revoke test-pt-report-isolation test-x86-pt-nx-protect test-x86-pt-write-protect test-x86-pt-revoke test-x86-access-gate test-x86-walk4-physical test-x86-walk4-auto test-x86-walk4-huge test-x86-walk4-indexed test-x86-walk4 test-x86-cr3-gate test-cr3-hw test-x86-upper-user test-x86-pde-2m test-x86-pdpt-1g test-x86-user-gdt test-x86-tss-state test-x86-tss-gdt test-native test-guard-pages test-memory-map test-arenas test-owner-binding test-reservations test-x86-pte test-x86-pt-commit test-x86-pf-gate test-x86-idt test-boot test-closure test-linux-inventory record-build

# Genuine native HIA single-owner upper-level user-access transition.
build/x86-upper-user.o: src/x86_upper_user_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-upper-user.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-upper-user.so: build/x86-upper-user.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-upper-user: build/x86-upper-user.so build/e820-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_upper_user_gate.py build/x86-upper-user.so
	$(PYTHON) tests/test_x86_upper_user_gate.py build/e820-allow-all.so --expect-unsafe

# Symbol-only native-HIA machine code rename for isolated ring3 hardware path.
build/upper-user-boot.o: build/x86-upper-user.o
	objcopy --redefine-sym f0=upper_user_f0 "$<" "$@"

# Stale PML4E expected-old HIA denial, before CPL3 entry.
build/boot-ring3-upper-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_RING3_UPPER_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/ring3-upper-stale-multiboot.elf: build/boot-ring3-upper-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/ring3-upper-stale.elf build/boot-ring3-upper-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o
	objcopy -O elf32-i386 build/ring3-upper-stale.elf "$@"

# Genuine HIA read-only 4KiB source -> exclusive mutable destination copy.
build/page-copy.o: src/page_copy.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.page-copy.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/page-copy.so: build/page-copy.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/page-copy-unsafe.o: tests/negative/page_copy_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/page-copy-unsafe.so: build/page-copy-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-page-copy
test-page-copy: build/page-copy.so build/page-copy-unsafe.so
	@set -eu; tmp=$$(mktemp build/.copy-byte-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/page_copy.hepta > "$$tmp"; \
	cmp "$$tmp" build/page-copy.o
	timeout 90 $(PYTHON) tests/test_page_copy.py build/page-copy.so
	$(PYTHON) tests/test_page_copy.py build/page-copy-unsafe.so --expect-unsafe

full-acceptance:
	$(PYTHON) tools/check_closure.py

clean:
	rm -rf build build/x86-user-gdt.o build/x86-user-gdt.so build/user-gdt-boot.o build/user-gdt-conflict.elf build/user-gdt-conflict-multiboot.elf build/boot-user-gdt-conflict.o


# Actual HIA Core v8 restricted CR3 long-mode state admission predicate.
# This does not emit/execute privileged MOV CR3 or change TLB hardware.
build/x86-cr3-gate.o: src/x86_cr3_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-cr3-gate.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-cr3-gate.so: build/x86-cr3-gate.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cr3-allow-all.o: tests/negative/cr3_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cr3-allow-all.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cr3-allow-all.so: build/cr3-allow-all.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-cr3-gate: build/x86-cr3-gate.so build/cr3-allow-all.so
	timeout 90 $(PYTHON) tests/test_x86_cr3_gate.py build/x86-cr3-gate.so --object build/x86-cr3-gate.o
	$(PYTHON) tests/test_x86_cr3_gate.py build/cr3-allow-all.so --expect-unsafe


# The privileged hardware state sampler is intentionally NON-HIA. This
# experiment calls unmodified native HIA Core v8 bytes and never writes CR3.
build/cr3-boot.o: build/x86-cr3-gate.o
	objcopy --redefine-sym cr3_admit=cr3_probe_f0 "$<" "$@"

build/cr3-unsafe-boot.o: build/cr3-allow-all.o
	objcopy --redefine-sym cr3_allow_all=cr3_probe_f0 "$<" "$@"

build/boot-cr3-live.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_CR3_LIVE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cr3-unsafe.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_CR3_UNSAFE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

CR3_HW_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o

build/cr3-live.elf: build/boot-cr3-live.o $(CR3_HW_SUPPORT) build/cr3-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cr3-live.o $(CR3_HW_SUPPORT) build/cr3-boot.o

build/cr3-unsafe.elf: build/boot-cr3-unsafe.o $(CR3_HW_SUPPORT) build/cr3-unsafe-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cr3-unsafe.o $(CR3_HW_SUPPORT) build/cr3-unsafe-boot.o

build/cr3-%-multiboot.elf: build/cr3-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-cr3-hw: build/cr3-live-multiboot.elf build/cr3-unsafe-multiboot.elf
	$(PYTHON) tests/test_cr3_qemu.py --qemu "$(QEMU)"

# Genuine HIA native four-level 4KiB supplied-entry translation/policy.
build/x86-walk4.o: src/x86_walk4_entries.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4.so: build/x86-walk4.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-walk4-unsafe.o: tests/negative/walk4_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-unsafe.so: build/x86-walk4-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-x86-walk4
test-x86-walk4: build/x86-walk4.so build/x86-walk4-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_walk4_entries.py build/x86-walk4.so --object build/x86-walk4.o
	$(PYTHON) tests/test_x86_walk4_entries.py build/x86-walk4-unsafe.so --expect-unsafe

# Native HIA four-level index extraction and parent-link checking on four
# caller-supplied 4KiB table snapshots; not a hardware CR3 page walk.
build/x86-walk4-indexed.o: src/x86_walk4_indexed.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-indexed.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-indexed.so: build/x86-walk4-indexed.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-walk4-indexed-unsafe.o: tests/negative/walk4_indexed_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-indexed-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-indexed-unsafe.so: build/x86-walk4-indexed-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-walk4-indexed: build/x86-walk4-indexed.so build/x86-walk4-indexed-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_walk4_indexed.py build/x86-walk4-indexed.so --object build/x86-walk4-indexed.o
	$(PYTHON) tests/test_x86_walk4_indexed.py build/x86-walk4-indexed-unsafe.so --expect-unsafe

# Genuine HIA Core v8 supplied-entry 2MiB/1GiB page translation, independent
# oracle, and dishonest HIA negative control (no hardware CR3/MMU claims).
build/x86-walk4-huge.o: src/x86_walk4_huge.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-huge.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-huge.so: build/x86-walk4-huge.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-walk4-huge-unsafe.o: tests/negative/walk4_huge_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-huge-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-huge-unsafe.so: build/x86-walk4-huge-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-walk4-huge: build/x86-walk4-huge.so build/x86-walk4-huge-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_walk4_huge.py build/x86-walk4-huge.so --object build/x86-walk4-huge.o
	$(PYTHON) tests/test_x86_walk4_huge.py build/x86-walk4-huge-unsafe.so --expect-unsafe


# Genuine HIA CR3-rooted walk through a permutable copied physical window.
# Not authenticated RAM, a hardware CR3 read, or a concurrent MMU manager.
build/x86-walk4-physical.o: src/x86_walk4_physical.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-physical.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-physical.so: build/x86-walk4-physical.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-walk4-physical: build/x86-walk4-physical.so build/x86-walk4-indexed-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_walk4_physical.py build/x86-walk4-physical.so --object build/x86-walk4-physical.o
	$(PYTHON) tests/test_x86_walk4_physical.py build/x86-walk4-indexed-unsafe.so --expect-unsafe

# Genuine HIA indexed page snapshots; CPU PS bits select 4KiB/2MiB/1GiB.
build/x86-walk4-auto.o: src/x86_walk4_auto.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-walk4-auto.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-walk4-auto.so: build/x86-walk4-auto.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-walk4-auto: build/x86-walk4-auto.so build/x86-walk4-indexed-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_walk4_auto.py build/x86-walk4-auto.so --object build/x86-walk4-auto.o
	$(PYTHON) tests/test_x86_walk4_auto.py build/x86-walk4-indexed-unsafe.so --expect-unsafe

# Native HIA effective paging rights for CPL0/CPL3, WP, SMEP, SMAP and NXE.
build/x86-access-gate.o: src/x86_access_gate.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-access-gate.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-access-gate.so: build/x86-access-gate.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-access-unsafe.o: tests/negative/x86_access_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-access-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-access-unsafe.so: build/x86-access-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-access-gate: build/x86-access-gate.so build/x86-access-unsafe.so build/x86-walk4-physical.so
	timeout 90 $(PYTHON) tests/test_x86_access_gate.py build/x86-access-gate.so --object build/x86-access-gate.o --walk-library build/x86-walk4-physical.so
	$(PYTHON) tests/test_x86_access_gate.py build/x86-access-unsafe.so --expect-unsafe


# Genuine native HIA PTE removal linked into isolated hardware observers.
build/pt-revoke-boot.o: build/x86-pt-revoke.o
	objcopy --redefine-sym f0=pt_revoke_f0 "$<" "$@"

build/boot-pt-revoke-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_REVOKE_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-revoke-fault-multiboot.elf: build/boot-pt-revoke-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-revoke-fault.elf build/boot-pt-revoke-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o
	objcopy -O elf32-i386 build/pt-revoke-fault.elf "$@"

build/boot-pt-revoke-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_REVOKE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-revoke-stale-multiboot.elf: build/boot-pt-revoke-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-revoke-stale.elf build/boot-pt-revoke-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o
	objcopy -O elf32-i386 build/pt-revoke-stale.elf "$@"

build/boot-pt-revoke-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_REVOKE_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-revoke-bypass-multiboot.elf: build/boot-pt-revoke-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-revoke-bypass.elf build/boot-pt-revoke-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-revoke-boot.o
	objcopy -O elf32-i386 build/pt-revoke-bypass.elf "$@"


# Genuine HIA RW->RO PTE writer: live QEMU fault plus independent stale and
# deliberately restored-RW controls. INVLPG and #PF entry remain non-HIA.
build/pt-protect-boot.o: build/x86-pt-write-protect.o
	objcopy --redefine-sym f0=pt_protect_f0 "$<" "$@"

build/boot-pt-protect-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PROTECT_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pt-protect-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PROTECT_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pt-protect-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PROTECT_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-protect-fault-multiboot.elf: build/boot-pt-protect-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-protect-fault.elf build/boot-pt-protect-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o
	objcopy -O elf32-i386 build/pt-protect-fault.elf "$@"

build/pt-protect-stale-multiboot.elf: build/boot-pt-protect-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-protect-stale.elf build/boot-pt-protect-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o
	objcopy -O elf32-i386 build/pt-protect-stale.elf "$@"

build/pt-protect-bypass-multiboot.elf: build/boot-pt-protect-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-protect-bypass.elf build/boot-pt-protect-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-protect-boot.o
	objcopy -O elf32-i386 build/pt-protect-bypass.elf "$@"

# Native HIA clears a single 4KiB leaf under a quiescent exclusive owner;
# no hardware INVLPG, TLB shootdown or concurrent CAS is implemented.
build/x86-pt-revoke.o: src/x86_pt_revoke.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-revoke.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-revoke.so: build/x86-pt-revoke.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-pt-revoke-unsafe.o: tests/negative/x86_pt_revoke_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-revoke-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-revoke-unsafe.so: build/x86-pt-revoke-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pt-revoke: build/x86-pt-revoke.so build/x86-pt-revoke-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_revoke.py build/x86-pt-revoke.so
	$(PYTHON) tests/test_x86_pt_revoke.py build/x86-pt-revoke-unsafe.so --expect-unsafe

# Native HIA exact-old quiescent downgrade; never claim SMP atomicity/TLB flush.
build/x86-pt-write-protect.o: src/x86_pt_write_protect.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-write-protect.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-write-protect.so: build/x86-pt-write-protect.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-pt-write-protect-unsafe.o: tests/negative/x86_pt_write_protect_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-write-protect-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-write-protect-unsafe.so: build/x86-pt-write-protect-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pt-write-protect: build/x86-pt-write-protect.so build/x86-pt-write-protect-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_write_protect.py build/x86-pt-write-protect.so
	$(PYTHON) tests/test_x86_pt_write_protect.py build/x86-pt-write-protect-unsafe.so --expect-unsafe

# Genuine native HIA RX->NX transition hardware experiments on PC/Q35.
# Privileged INVLPG and exception entry remain in the non-HIA test bridge.
build/pt-nx-boot.o: build/x86-pt-nx-protect.o
	objcopy --redefine-sym f0=pt_nx_f0 "$<" "$@"

build/boot-pt-nx-fault.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_NX_FAULT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-nx-fault-multiboot.elf: build/boot-pt-nx-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-nx-fault.elf build/boot-pt-nx-fault.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o
	objcopy -O elf32-i386 build/pt-nx-fault.elf "$@"

build/boot-pt-nx-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_NX_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-nx-stale-multiboot.elf: build/boot-pt-nx-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-nx-stale.elf build/boot-pt-nx-stale.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o
	objcopy -O elf32-i386 build/pt-nx-stale.elf "$@"

build/boot-pt-nx-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_NX_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/pt-nx-bypass-multiboot.elf: build/boot-pt-nx-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/pt-nx-bypass.elf build/boot-pt-nx-bypass.o build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pt-nx-boot.o
	objcopy -O elf32-i386 build/pt-nx-bypass.elf "$@"

# Genuine HIA single-owner RX->R/NX PTE execute-disable; no privileged TLB op.
build/x86-pt-nx-protect.o: src/x86_pt_nx_protect.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-nx-protect.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-nx-protect.so: build/x86-pt-nx-protect.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-pt-nx-protect-unsafe.o: tests/negative/x86_pt_nx_protect_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-nx-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-nx-protect-unsafe.so: build/x86-pt-nx-protect-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pt-nx-protect: build/x86-pt-nx-protect.so build/x86-pt-nx-protect-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_nx_protect.py build/x86-pt-nx-protect.so
	$(PYTHON) tests/test_x86_pt_nx_protect.py build/x86-pt-nx-protect-unsafe.so --expect-unsafe

# Genuine HIA single-owner 4KiB user-to-supervisor PTE downgrade.
# This does not establish TLB shootdown, hardware ring-3 fault, or atomicity.
build/x86-pt-user-revoke.o: src/x86_pt_user_revoke.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-user-revoke.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-user-revoke.so: build/x86-pt-user-revoke.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-pt-user-revoke-unsafe.o: tests/negative/x86_pt_user_revoke_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-user-revoke-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-pt-user-revoke-unsafe.so: build/x86-pt-user-revoke-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-pt-user-revoke: build/x86-pt-user-revoke.so build/x86-pt-user-revoke-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_user_revoke.py build/x86-pt-user-revoke.so
	$(PYTHON) tests/test_x86_pt_user_revoke.py build/x86-pt-user-revoke-unsafe.so --expect-unsafe


# Native HIA PML4 root-page read-only admission; not authenticated physical RAM.
build/x86-cr3-root.o: src/x86_cr3_root.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-cr3-root.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-cr3-root.so: build/x86-cr3-root.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-cr3-root-unsafe.o: tests/negative/x86_cr3_root_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-cr3-root-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-cr3-root-unsafe.so: build/x86-cr3-root-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-cr3-root: build/x86-cr3-root.so build/x86-cr3-root-unsafe.so
	@set -eu; tmp=$$(mktemp build/.x86-cr3-root-byte-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_cr3_root.hepta > "$$tmp"; \
	cmp "$$tmp" build/x86-cr3-root.o
	timeout 90 $(PYTHON) tests/test_x86_cr3_root.py build/x86-cr3-root.so
	$(PYTHON) tests/test_x86_cr3_root.py build/x86-cr3-root-unsafe.so --expect-unsafe
	@set -eux; bad=$$(mktemp build/.x86-root-readonly-negative.XXXXXX); good=$$(mktemp build/.x86-root-mutable-positive.XXXXXX); \
	  source=$$(mktemp build/.x86-root-mutable-source.XXXXXX); trap 'rm -f "$$bad" "$$good" "$$source"' EXIT HUP INT TERM; \
	  set +e; env -i PATH= "$(HEPTA_COMPILER)" < tests/negative/x86_cr3_root_readonly_store.hepta > "$$bad"; status=$$?; set -e; \
	  test "$$status" -eq 2 && test ! -s "$$bad" || { echo "readonly root store not rejected with invalid-source status=2" >&2; exit 1; }; \
	  sed 's/_ = buffer.store(root,index,zero)/ignored:u8 = buffer.load(root,index)/g' tests/negative/x86_cr3_root_readonly_store.hepta > "$$source"; \
	  env -i PATH= "$(HEPTA_COMPILER)" < "$$source" > "$$good"; test -s "$$good"; \
	  nm_undefined=$$(nm -u "$$good") && test -z "$$nm_undefined" || exit 1; echo "read-only loan store rejected; otherwise-identical read-only helper compiled"

# Isolated CR3-root hardware observer: CPUID/MOV CR3 remain NON-HIA.
build/root-native-boot.o: build/x86-cr3-root.o
	objcopy --redefine-sym f0=root_native_f0 "$<" "$@"
build/root-unsafe-native-boot.o: build/x86-cr3-root-unsafe.o
	objcopy --redefine-sym f0=root_native_f0 "$<" "$@"
build/boot-root-live.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_ROOT_LIVE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-root-unsafe.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_ROOT_UNSAFE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-root-spoof.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_ROOT_SPOOF=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
ROOT_HW_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
build/root-live.elf: build/boot-root-live.o $(ROOT_HW_SUPPORT) build/root-native-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-root-live.o $(ROOT_HW_SUPPORT) build/root-native-boot.o
build/root-unsafe.elf: build/boot-root-unsafe.o $(ROOT_HW_SUPPORT) build/root-unsafe-native-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-root-unsafe.o $(ROOT_HW_SUPPORT) build/root-unsafe-native-boot.o
build/root-spoof.elf: build/boot-root-spoof.o $(ROOT_HW_SUPPORT) build/root-native-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-root-spoof.o $(ROOT_HW_SUPPORT) build/root-native-boot.o
build/root-%-multiboot.elf: build/root-%.elf
	objcopy -O elf32-i386 "$<" "$@"
test-cr3-root-hw: build/root-live-multiboot.elf build/root-unsafe-multiboot.elf build/root-spoof-multiboot.elf
	$(PYTHON) tests/test_cr3_root_qemu.py --qemu "$(QEMU)"

# Real HIA page memory zeroing; only a caller-owned exact 4KiB capability.
build/page-zero.o: src/page_zero.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.page-zero.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/page-zero.so: build/page-zero.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/page-zero-unsafe.o: tests/negative/page_zero_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/page-zero-unsafe.so: build/page-zero-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-page-zero: build/page-zero.so build/page-zero-unsafe.so
	@set -eu; tmp=$$(mktemp build/.page-zero-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/page_zero.hepta > "$$tmp"; \
	cmp "$$tmp" build/page-zero.o
	timeout 90 $(PYTHON) tests/test_page_zero.py build/page-zero.so
	$(PYTHON) tests/test_page_zero.py build/page-zero-unsafe.so --expect-unsafe

# QEMU bare-metal verification of the exact native HIA page-zero object against
# E820-admitted and HIA-PMM-allocated physical pages in two separate zones.
# All privilege, firmware transport, PMM coordination and readback are clearly
# labeled NON-HIA test observer code, not a HIA page-zero ownership proof.
build/page-zero-boot.o: build/page-zero.o
	objcopy --redefine-sym f0=page_zero_f0 "$<" "$@"

build/page-zero-dishonest-boot.o: build/page-zero-unsafe.o
	objcopy --redefine-sym f0=page_zero_f0 "$<" "$@"

build/boot-page-zero-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_ZERO_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-page-zero-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_ZERO_HW=1 -DHEPTAKERNEL_TEST_PAGE_ZERO_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

PAGE_ZERO_HW_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o

build/page-zero-hw.elf: build/boot-page-zero-hw.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-zero-hw.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o

build/page-zero-dishonest.elf: build/boot-page-zero-hw.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-zero-hw.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-dishonest-boot.o

build/page-zero-decoy.elf: build/boot-page-zero-decoy.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-zero-decoy.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o

# Deliberate physical-reuse bypass: it forges the HIA reply but leaves
# reallocated real RAM dirty. Independent QEMU RAM readback must reject it.
build/boot-page-zero-recycle-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_ZERO_HW=1 -DHEPTAKERNEL_TEST_PAGE_ZERO_RECYCLE_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/page-zero-recycle-bypass.elf: build/boot-page-zero-recycle-bypass.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-zero-recycle-bypass.o $(PAGE_ZERO_HW_SUPPORT) build/page-zero-boot.o

build/page-zero-%-multiboot.elf: build/page-zero-%.elf
	objcopy -O elf32-i386 "$<" "$@"

.PHONY: test-page-zero-hw
test-page-zero-hw: build/page-zero-hw-multiboot.elf build/page-zero-dishonest-multiboot.elf build/page-zero-decoy-multiboot.elf build/page-zero-recycle-bypass-multiboot.elf
	@set -eu; original=$$(mktemp build/.page-zero-original.XXXXXX); renamed=$$(mktemp build/.page-zero-renamed.XXXXXX); \
	  trap 'rm -f "$$original" "$$renamed"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$original" build/page-zero.o /dev/null; \
	  objcopy --dump-section .text="$$renamed" build/page-zero-boot.o /dev/null; \
	  cmp "$$original" "$$renamed"
	$(PYTHON) tests/test_page_zero_qemu.py --qemu "$(QEMU)"

# Actual native HIA page_copy on two disjoint E820/HIA-PMM-owned cross-zone
# physical page pairs; the explicit NON-HIA QEMU bridge is solely observer.
build/page-copy-boot.o: build/page-copy.o
	objcopy --redefine-sym f0=page_copy_f0 "$<" "$@"

build/page-copy-dishonest-boot.o: build/page-copy-unsafe.o
	objcopy --redefine-sym f0=page_copy_f0 "$<" "$@"

build/boot-page-copy-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-page-copy-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-page-copy-source-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_SOURCE_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

# Inject HIA PMM header identity and free-bitmap/accounting inconsistencies
# before the first HIA page_copy: both independent negative images must fail.
build/boot-page-copy-owner-base-forge.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_OWNER_BASE_FORGE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-page-copy-owner-count-forge.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_OWNER_COUNT_FORGE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

PAGE_COPY_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT)

build/page-copy-hw.elf: build/boot-page-copy-hw.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-hw.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o

build/page-copy-dishonest.elf: build/boot-page-copy-hw.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-hw.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-dishonest-boot.o

build/page-copy-decoy.elf: build/boot-page-copy-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o

build/page-copy-source-decoy.elf: build/boot-page-copy-source-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-source-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o

build/page-copy-owner-base-forge.elf: build/boot-page-copy-owner-base-forge.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-owner-base-forge.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o

build/page-copy-owner-count-forge.elf: build/boot-page-copy-owner-count-forge.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-owner-count-forge.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o

build/page-copy-%-multiboot.elf: build/page-copy-%.elf
	objcopy -O elf32-i386 "$<" "$@"

# Copy-then-detach data path using two *original* HIA native functions:
# first copy each cross-zone physical page, then HIA-zero its destination.
# Dishonest variant substitutes a genuine compiled HIA no-op for the zero.
build/boot-page-copy-detach.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_DETACH=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-page-copy-detach-source-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PAGE_COPY_HW=1 -DHEPTAKERNEL_TEST_PAGE_COPY_DETACH=1 -DHEPTAKERNEL_TEST_PAGE_COPY_DETACH_SOURCE_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/page-copy-detach.elf: build/boot-page-copy-detach.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-detach.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-boot.o

build/page-copy-detach-bypass.elf: build/boot-page-copy-detach.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-detach.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-dishonest-boot.o

build/page-copy-detach-source-decoy.elf: build/boot-page-copy-detach-source-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-page-copy-detach-source-decoy.o $(PAGE_COPY_HW_SUPPORT) build/page-copy-boot.o build/page-zero-boot.o

.PHONY: test-page-copy-hw
test-page-copy-hw: build/page-copy-hw-multiboot.elf build/page-copy-dishonest-multiboot.elf build/page-copy-decoy-multiboot.elf build/page-copy-source-decoy-multiboot.elf build/page-copy-owner-base-forge-multiboot.elf build/page-copy-owner-count-forge-multiboot.elf build/page-copy-detach-multiboot.elf build/page-copy-detach-bypass-multiboot.elf build/page-copy-detach-source-decoy-multiboot.elf
	@set -eu; original=$$(mktemp build/.page-copy-original.XXXXXX); renamed=$$(mktemp build/.page-copy-renamed.XXXXXX); \
	  trap 'rm -f "$$original" "$$renamed"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$original" build/page-copy.o /dev/null; \
	  objcopy --dump-section .text="$$renamed" build/page-copy-boot.o /dev/null; \
	  cmp "$$original" "$$renamed"; \
	  objcopy --dump-section .text="$$original" build/page-zero.o /dev/null; \
	  objcopy --dump-section .text="$$renamed" build/page-zero-boot.o /dev/null; \
	  cmp "$$original" "$$renamed"
	$(PYTHON) tests/test_page_copy_qemu.py --qemu "$(QEMU)"

# Bounded single-owner COW reference-count byte transition, NOT an SMP primitive.
build/cow-refcount.o: src/cow_refcount.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-refcount.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-refcount.so: build/cow-refcount.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-refcount-unsafe.o: tests/negative/cow_refcount_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/cow-refcount-unsafe.so: build/cow-refcount-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-cow-refcount
test-cow-refcount: build/cow-refcount.so build/cow-refcount-unsafe.so
	@set -eu; tmp=$$(mktemp build/.cow-byte-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_refcount.hepta > "$$tmp"; \
	cmp "$$tmp" build/cow-refcount.o
	timeout 90 $(PYTHON) tests/test_cow_refcount.py build/cow-refcount.so
	$(PYTHON) tests/test_cow_refcount.py build/cow-refcount-unsafe.so --expect-unsafe


# Isolated PC/Q35 native-HIA refcount transitions in actual QEMU guest RAM.
# The explicitly non-HIA bridge performs the independent byte-level oracle.
build/cow-refcount-boot.o: build/cow-refcount.o
	objcopy --redefine-sym f0=cow_refcount_f0 "$<" "$@"

build/cow-refcount-dishonest-boot.o: build/cow-refcount-unsafe.o
	objcopy --redefine-sym f0=cow_refcount_f0 "$<" "$@"

build/boot-cow-refcount-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_REFCOUNT_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-refcount-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_REFCOUNT_HW=1 -DHEPTAKERNEL_TEST_COW_REFCOUNT_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-refcount-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_REFCOUNT_HW=1 -DHEPTAKERNEL_TEST_COW_REFCOUNT_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_REFCOUNT_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT)

build/cow-refcount-hw.elf: build/boot-cow-refcount-hw.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-refcount-hw.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o

build/cow-refcount-dishonest.elf: build/boot-cow-refcount-hw.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-refcount-hw.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-dishonest-boot.o

build/cow-refcount-stale.elf: build/boot-cow-refcount-stale.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-refcount-stale.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o

build/cow-refcount-decoy.elf: build/boot-cow-refcount-decoy.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-refcount-decoy.o $(COW_REFCOUNT_HW_SUPPORT) build/cow-refcount-boot.o

build/cow-refcount-%-multiboot.elf: build/cow-refcount-%.elf
	objcopy -O elf32-i386 "$<" "$@"

.PHONY: test-cow-refcount-hw
test-cow-refcount-hw: build/cow-refcount-hw-multiboot.elf build/cow-refcount-dishonest-multiboot.elf build/cow-refcount-stale-multiboot.elf build/cow-refcount-decoy-multiboot.elf
	@set -eu; original=$$(mktemp build/.cow-original.XXXXXX); renamed=$$(mktemp build/.cow-boot.XXXXXX); \
	  trap 'rm -f "$$original" "$$renamed"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$original" build/cow-refcount.o /dev/null; \
	  objcopy --dump-section .text="$$renamed" build/cow-refcount-boot.o /dev/null; \
	  cmp "$$original" "$$renamed"
	timeout 130 $(PYTHON) tests/test_cow_refcount_qemu.py --qemu "$(QEMU)"



# Genuine HIA Core v8 unpublished COW split abort (page zero + refcount restore).
build/cow-abort.o: src/cow_abort.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-abort.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-abort.so: build/cow-abort.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-abort-unsafe.o: tests/negative/cow_abort_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/cow-abort-unsafe.so: build/cow-abort-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-cow-abort
test-cow-abort: build/cow-abort.so build/cow-abort-unsafe.so build/cow-split.so
	@set -eu; tmp=$$(mktemp build/.cow-abort-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_abort.hepta > "$$tmp"; cmp "$$tmp" build/cow-abort.o
	timeout 90 $(PYTHON) tests/test_cow_abort.py build/cow-abort.so --split-library build/cow-split.so
	$(PYTHON) tests/test_cow_abort.py build/cow-abort-unsafe.so --expect-unsafe

# Genuine HIA Core v8 single-owner shared-page detach+copy (not atomic COW).
build/cow-split.o: src/cow_split.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-split.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-split.so: build/cow-split.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-split-unsafe.o: tests/negative/cow_split_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/cow-split-unsafe.so: build/cow-split-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-cow-split
test-cow-split: build/cow-split.so build/cow-split-unsafe.so
	@set -eu; tmp=$$(mktemp build/.cow-split-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_split.hepta > "$$tmp"; \
	cmp "$$tmp" build/cow-split.o
	timeout 90 $(PYTHON) tests/test_cow_split.py build/cow-split.so
	$(PYTHON) tests/test_cow_split.py build/cow-split-unsafe.so --expect-unsafe


# Real HIA native page+count COW split in E820/PMM guest physical RAM.
build/cow-split-boot.o: build/cow-split.o
	objcopy --redefine-sym f0=cow_split_f0 "$<" "$@"

build/cow-split-dishonest-boot.o: build/cow-split-unsafe.o
	objcopy --redefine-sym f0=cow_split_f0 "$<" "$@"

build/boot-cow-split-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_SPLIT_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-split-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_SPLIT_HW=1 -DHEPTAKERNEL_TEST_COW_SPLIT_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-split-dest-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_SPLIT_HW=1 -DHEPTAKERNEL_TEST_COW_SPLIT_DEST_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-split-source-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_SPLIT_HW=1 -DHEPTAKERNEL_TEST_COW_SPLIT_SOURCE_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_SPLIT_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT)

build/cow-split-hw.elf: build/boot-cow-split-hw.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-split-hw.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o

build/cow-split-dishonest.elf: build/boot-cow-split-hw.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-split-hw.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-dishonest-boot.o

build/cow-split-stale.elf: build/boot-cow-split-stale.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-split-stale.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o

build/cow-split-dest-decoy.elf: build/boot-cow-split-dest-decoy.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-split-dest-decoy.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o

build/cow-split-source-decoy.elf: build/boot-cow-split-source-decoy.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-split-source-decoy.o $(COW_SPLIT_HW_SUPPORT) build/cow-split-boot.o

build/cow-split-%-multiboot.elf: build/cow-split-%.elf
	objcopy -O elf32-i386 "$<" "$@"

.PHONY: test-cow-split-hw
test-cow-split-hw: build/cow-split-hw-multiboot.elf build/cow-split-dishonest-multiboot.elf build/cow-split-stale-multiboot.elf build/cow-split-dest-decoy-multiboot.elf build/cow-split-source-decoy-multiboot.elf
	@set -eu; original=$$(mktemp build/.split-original.XXXXXX); renamed=$$(mktemp build/.split-boot.XXXXXX); \
	  trap 'rm -f "$$original" "$$renamed"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$original" build/cow-split.o /dev/null; \
	  objcopy --dump-section .text="$$renamed" build/cow-split-boot.o /dev/null; \
	  cmp "$$original" "$$renamed"
	timeout 180 $(PYTHON) tests/test_cow_split_qemu.py --qemu "$(QEMU)"

# HIA-native restricted COW private-frame PTE transition, single-owner only.
build/cow-pte-swap.o: src/cow_pte_swap.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-pte-swap.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-pte-swap.so: build/cow-pte-swap.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-pte-swap-unsafe.o: tests/negative/cow_pte_swap_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-pte-swap-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-pte-swap-unsafe.so: build/cow-pte-swap-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-cow-pte-swap
test-cow-pte-swap: build/cow-pte-swap.so build/cow-pte-swap-unsafe.so
	@set -eu; tmp=$$(mktemp build/.cow-pte-swap-byte.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_pte_swap.hepta > "$$tmp"; cmp "$$tmp" build/cow-pte-swap.o
	timeout 90 $(PYTHON) tests/test_cow_pte_swap.py build/cow-pte-swap.so
	$(PYTHON) tests/test_cow_pte_swap.py build/cow-pte-swap-unsafe.so --expect-unsafe

# Actual supervisor #PF -> original HIA native COW PTE remap -> non-HIA INVLPG
# -> IRETQ retry of exact store and full physical page-byte oracle.
# The privilege/exception bridge is NEVER classified as HIA.
build/cow-pte-boot.o: build/cow-pte-swap.o
	objcopy --redefine-sym f0=cow_pte_f0 "$<" "$@"

build/cow-pte-dishonest-boot.o: build/cow-pte-swap-unsafe.o
	objcopy --redefine-sym f0=cow_pte_f0 "$<" "$@"

build/boot-cow-pte-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-pte-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_PTE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-pte-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_PTE_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_PTE_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT)

build/cow-pte-hw.elf: build/boot-cow-pte-hw.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-pte-hw.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o

build/cow-pte-stale.elf: build/boot-cow-pte-stale.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-pte-stale.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o

build/cow-pte-bypass.elf: build/boot-cow-pte-bypass.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-pte-bypass.o $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o

build/cow-pte-dishonest.elf: build/boot-cow-pte-hw.o $(COW_PTE_HW_SUPPORT) build/cow-pte-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-pte-hw.o $(COW_PTE_HW_SUPPORT) build/cow-pte-dishonest-boot.o

build/cow-pte-%-multiboot.elf: build/cow-pte-%.elf
	objcopy -O elf32-i386 "$<" "$@"

.PHONY: test-cow-pte-hw
test-cow-pte-hw: build/cow-pte-hw-multiboot.elf build/cow-pte-stale-multiboot.elf build/cow-pte-bypass-multiboot.elf build/cow-pte-dishonest-multiboot.elf
	@set -eu; orig=$$(mktemp build/.cow-pte-original.XXXXXX); boot=$$(mktemp build/.cow-pte-boot.XXXXXX); \
	  trap 'rm -f "$$orig" "$$boot"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$orig" build/cow-pte-swap.o /dev/null; \
	  objcopy --dump-section .text="$$boot" build/cow-pte-boot.o /dev/null; \
	  cmp "$$orig" "$$boot"
	timeout 160 $(PYTHON) tests/test_cow_pte_swap_qemu.py --qemu "$(QEMU)"

# One actual QEMU #PF: unmodified HIA cow_split clones full 4KiB plus counts,
# then unmodified HIA cow_pte_swap replaces the live PTE. Privilege/IRET is
# explicitly the non-HIA assembly oracle, not a HIA kernel implementation.
.PHONY: test-cow-integrated-hw
build/boot-cow-integrated-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-integrated-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-integrated-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_INTEGRATED_SUPPORT := $(COW_PTE_HW_SUPPORT) build/cow-pte-boot.o

build/cow-integrated-hw.elf: build/boot-cow-integrated-hw.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-hw.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o

build/cow-integrated-stale.elf: build/boot-cow-integrated-stale.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-stale.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o

build/cow-integrated-dishonest.elf: build/boot-cow-integrated-hw.o $(COW_INTEGRATED_SUPPORT) build/cow-split-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-hw.o $(COW_INTEGRATED_SUPPORT) build/cow-split-dishonest-boot.o

build/cow-integrated-decoy.elf: build/boot-cow-integrated-decoy.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-decoy.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o

build/cow-abort-boot.o: build/cow-abort.o
	objcopy --redefine-sym f0=cow_abort_f0 "$<" "$@"

build/cow-abort-dishonest-boot.o: build/cow-abort-unsafe.o
	objcopy --redefine-sym f0=cow_abort_f0 "$<" "$@"

build/boot-cow-integrated-abort.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/cow-integrated-abort.elf: build/boot-cow-integrated-abort.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-abort.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-boot.o

build/cow-integrated-abort-noop.elf: build/boot-cow-integrated-abort.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-abort.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-dishonest-boot.o

# A genuine HIA PTE-guarded abort reads eight bytes from the live QEMU
# page-table leaf, independently observing late publication and stale header.
build/cow-abort-pte-guarded-boot.o: build/cow-abort-pte-guarded.o
	objcopy --redefine-sym f0=cow_abort_pte_guarded_f0 "$<" "$@"

build/cow-abort-pte-guarded-dishonest-boot.o: build/cow-abort-pte-guarded-noop.o
	objcopy --redefine-sym f0=cow_abort_pte_guarded_f0 "$<" "$@"

build/boot-cow-integrated-guarded.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT_GUARDED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-integrated-guarded-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT_GUARDED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_GUARD_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-integrated-guarded-published.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT_GUARDED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_GUARD_PUBLISHED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_GUARDED_SUPPORT := $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-pte-guarded-boot.o

build/cow-integrated-guarded.elf: build/boot-cow-integrated-guarded.o $(COW_GUARDED_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-guarded.o $(COW_GUARDED_SUPPORT)

build/cow-integrated-guarded-stale.elf: build/boot-cow-integrated-guarded-stale.o $(COW_GUARDED_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-guarded-stale.o $(COW_GUARDED_SUPPORT)

build/cow-integrated-guarded-published.elf: build/boot-cow-integrated-guarded-published.o $(COW_GUARDED_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-guarded-published.o $(COW_GUARDED_SUPPORT)

build/cow-integrated-guarded-noop.elf: build/boot-cow-integrated-guarded.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-pte-guarded-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-guarded.o $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o build/cow-abort-pte-guarded-dishonest-boot.o


# Native HIA PMM release/reissue after genuine HIA live-PTE-guarded abort.
COW_RECYCLE_FLAGS := -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_ABORT_GUARDED=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED_RECYCLE=1
COW_RECYCLE_SUPPORT := $(COW_GUARDED_SUPPORT) build/cow-frame-binding-boot.o

build/boot-cow-integrated-recycle.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(COW_RECYCLE_FLAGS) -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-integrated-recycle-double.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(COW_RECYCLE_FLAGS) -DHEPTAKERNEL_TEST_COW_INTEGRATED_RECYCLE_DOUBLE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/cow-integrated-recycle.elf: build/boot-cow-integrated-recycle.o $(COW_RECYCLE_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-recycle.o $(COW_RECYCLE_SUPPORT)

build/cow-integrated-recycle-double.elf: build/boot-cow-integrated-recycle-double.o $(COW_RECYCLE_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-integrated-recycle-double.o $(COW_RECYCLE_SUPPORT)

build/cow-integrated-%-multiboot.elf: build/cow-integrated-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-cow-integrated-hw: build/cow-integrated-hw-multiboot.elf build/cow-integrated-stale-multiboot.elf build/cow-integrated-dishonest-multiboot.elf build/cow-integrated-decoy-multiboot.elf build/cow-integrated-abort-multiboot.elf build/cow-integrated-abort-noop-multiboot.elf build/cow-integrated-guarded-multiboot.elf build/cow-integrated-guarded-noop-multiboot.elf build/cow-integrated-guarded-stale-multiboot.elf build/cow-integrated-guarded-published-multiboot.elf build/cow-integrated-recycle-multiboot.elf build/cow-integrated-recycle-double-multiboot.elf
	@set -eu; a=$$(mktemp build/.cow-integrated-split-a.XXXXXX); b=$$(mktemp build/.cow-integrated-split-b.XXXXXX); c=$$(mktemp build/.cow-integrated-pte-a.XXXXXX); d=$$(mktemp build/.cow-integrated-pte-b.XXXXXX); \
	  trap 'rm -f "$$a" "$$b" "$$c" "$$d"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$a" build/cow-split.o /dev/null; objcopy --dump-section .text="$$b" build/cow-split-boot.o /dev/null; cmp "$$a" "$$b"; \
	  objcopy --dump-section .text="$$c" build/cow-pte-swap.o /dev/null; objcopy --dump-section .text="$$d" build/cow-pte-boot.o /dev/null; cmp "$$c" "$$d"; \
	  objcopy --dump-section .text="$$a" build/cow-abort.o /dev/null; objcopy --dump-section .text="$$b" build/cow-abort-boot.o /dev/null; cmp "$$a" "$$b"; \
	  objcopy --dump-section .text="$$a" build/cow-abort-pte-guarded.o /dev/null; objcopy --dump-section .text="$$b" build/cow-abort-pte-guarded-boot.o /dev/null; cmp "$$a" "$$b"
	timeout 240 $(PYTHON) tests/test_cow_integrated_qemu.py --qemu "$(QEMU)"

# Native Core v8 PTE-guarded prepublication COW cleanup (single-owner).
# The trusted caller must supply the actual live PTE as the eight-byte readbuf.
build/cow-abort-pte-guarded.o: src/cow_abort_pte_guarded.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-abort-pte-guarded.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-abort-pte-guarded.so: build/cow-abort-pte-guarded.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-abort-pte-guarded-noop.o: tests/negative/cow_abort_pte_guarded_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/cow-abort-pte-guarded-noop.so: build/cow-abort-pte-guarded-noop.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-cow-abort-pte-guarded
test-cow-abort-pte-guarded: build/cow-abort-pte-guarded.so build/cow-abort-pte-guarded-noop.so build/cow-split.so
	@set -eu; tmp=$$(mktemp build/.cow-abort-pte-guarded-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_abort_pte_guarded.hepta > "$$tmp"; cmp "$$tmp" build/cow-abort-pte-guarded.o
	timeout 90 $(PYTHON) tests/test_cow_abort_pte_guarded.py build/cow-abort-pte-guarded.so --split-library build/cow-split.so
	$(PYTHON) tests/test_cow_abort_pte_guarded.py build/cow-abort-pte-guarded-noop.so --expect-unsafe

# Read-only native HIA admission binds the live COW PTE to two allocated
# frames of one actual HIA PMM arena; no non-HIA COW implementation.
.PHONY: test-cow-frame-binding
build/cow-frame-binding.o: src/cow_frame_binding.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-frame-binding.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-frame-binding.so: build/cow-frame-binding.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/cow-frame-binding-noop.o: tests/negative/cow_frame_binding_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.cow-frame-binding-noop.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/cow-frame-binding-noop.so: build/cow-frame-binding-noop.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-cow-frame-binding: build/cow-frame-binding.so build/cow-frame-binding-noop.so
	@set -eu; tmp=$$(mktemp build/.cow-frame-binding-byte.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/cow_frame_binding.hepta > "$$tmp"; cmp "$$tmp" build/cow-frame-binding.o
	timeout 90 $(PYTHON) tests/test_cow_frame_binding.py build/cow-frame-binding.so
	$(PYTHON) tests/test_cow_frame_binding.py build/cow-frame-binding-noop.so --expect-unsafe

# Quiescent QEMU integration: native HIA PMM allocation, actual live PTE,
# native read-only HIA frame-binding gate, then hardware #PF/COW remap.
# All privileged setup/exception instructions remain NON-HIA boot bridge.
.PHONY: test-cow-frame-binding-hw
build/cow-frame-binding-boot.o: build/cow-frame-binding.o
	objcopy --redefine-sym f0=cow_frame_binding_f0 "$<" "$@"

build/cow-frame-binding-dishonest-boot.o: build/cow-frame-binding-noop.o
	objcopy --redefine-sym f0=cow_frame_binding_f0 "$<" "$@"

build/boot-cow-binding-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-binding-pte-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_PTE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-binding-bitmap.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_BITMAP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-cow-binding-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_BITMAP=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

COW_BINDING_HW_SUPPORT := $(COW_INTEGRATED_SUPPORT) build/cow-split-boot.o

build/cow-binding-hw.elf: build/boot-cow-binding-hw.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-binding-hw.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o

build/cow-binding-pte-stale.elf: build/boot-cow-binding-pte-stale.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-binding-pte-stale.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o

build/cow-binding-bitmap.elf: build/boot-cow-binding-bitmap.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-binding-bitmap.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o

build/cow-binding-noop.elf: build/boot-cow-binding-noop.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-cow-binding-noop.o $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-dishonest-boot.o

build/cow-binding-%-multiboot.elf: build/cow-binding-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-cow-frame-binding-hw: build/cow-binding-hw-multiboot.elf build/cow-binding-pte-stale-multiboot.elf build/cow-binding-bitmap-multiboot.elf build/cow-binding-noop-multiboot.elf
	@set -eu; a=$$(mktemp build/.cow-binding-hia-source.XXXXXX); b=$$(mktemp build/.cow-binding-hia-linked.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$a" build/cow-frame-binding.o /dev/null; objcopy --dump-section .text="$$b" build/cow-frame-binding-boot.o /dev/null; cmp "$$a" "$$b"; \
	  objcopy --dump-section .text="$$a" build/cow-frame-binding-noop.o /dev/null; objcopy --dump-section .text="$$b" build/cow-frame-binding-dishonest-boot.o /dev/null; cmp "$$a" "$$b"
	timeout 180 $(PYTHON) tests/test_cow_frame_binding_qemu.py --qemu "$(QEMU)"

# Genuine native HIA complete PMM bitmap scan; not an atomic/privileged COW path.
build/pmm-bitmap-integrity.o: src/pmm_bitmap_integrity.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pmm-bitmap.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/pmm-bitmap-integrity.so: build/pmm-bitmap-integrity.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/pmm-bitmap-unsafe.o: tests/negative/pmm_bitmap_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pmm-bitmap-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/pmm-bitmap-unsafe.so: build/pmm-bitmap-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-pmm-bitmap-integrity
test-pmm-bitmap-integrity: build/pmm-bitmap-integrity.so build/pmm-bitmap-unsafe.so
	timeout 90 $(PYTHON) tests/test_pmm_bitmap_integrity.py build/pmm-bitmap-integrity.so > build/pmm-bitmap-report.json
	$(PYTHON) tests/test_pmm_bitmap_integrity.py build/pmm-bitmap-unsafe.so --expect-unsafe
	@set -eu; compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	one=$$(mktemp build/.pmm-bitmap-repro1.XXXXXX); two=$$(mktemp build/.pmm-bitmap-repro2.XXXXXX); \
	trap 'rm -f "$$one" "$$two"' EXIT HUP INT TERM; \
	env -i PATH='' "$$compiler" < src/pmm_bitmap_integrity.hepta > "$$one"; \
	env -i PATH='' "$$compiler" < src/pmm_bitmap_integrity.hepta > "$$two"; \
	cmp build/pmm-bitmap-integrity.o "$$one"; cmp "$$one" "$$two"


# Real HIA PMM integrity scan gates the QEMU hardware COW path.
# The x86 privileged setup, exception return and observer remain NON-HIA.
.PHONY: test-pmm-bitmap-hw
build/pmm-bitmap-boot.o: build/pmm-bitmap-integrity.o
	objcopy --redefine-sym f0=pmm_bitmap_integrity_f0 "$<" "$@"

build/pmm-bitmap-dishonest-boot.o: build/pmm-bitmap-unsafe.o
	objcopy --redefine-sym f0=pmm_bitmap_integrity_f0 "$<" "$@"

PMM_BITMAP_HW_FLAGS := -DHEPTAKERNEL_TEST_COW_PTE_HW=1 -DHEPTAKERNEL_TEST_COW_INTEGRATED=1 -DHEPTAKERNEL_TEST_COW_FRAME_BINDING_HW=1 -DHEPTAKERNEL_TEST_PMM_BITMAP_COW_HW=1
build/boot-pmm-bitmap-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(PMM_BITMAP_HW_FLAGS) -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pmm-bitmap-free-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(PMM_BITMAP_HW_FLAGS) -DHEPTAKERNEL_TEST_PMM_BITMAP_FREE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pmm-bitmap-reserved-missing.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(PMM_BITMAP_HW_FLAGS) -DHEPTAKERNEL_TEST_PMM_BITMAP_RESERVED_MISSING=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pmm-bitmap-tail-dirty.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(PMM_BITMAP_HW_FLAGS) -DHEPTAKERNEL_TEST_PMM_BITMAP_TAIL_DIRTY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-pmm-bitmap-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc $(PMM_BITMAP_HW_FLAGS) -DHEPTAKERNEL_TEST_PMM_BITMAP_FREE_STALE=1 -DHEPTAKERNEL_TEST_PMM_BITMAP_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

PMM_BITMAP_HW_SUPPORT := $(COW_BINDING_HW_SUPPORT) build/cow-frame-binding-boot.o
build/pmm-bitmap-hw.elf: build/boot-pmm-bitmap-hw.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-pmm-bitmap-hw.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o

build/pmm-bitmap-free-stale.elf: build/boot-pmm-bitmap-free-stale.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-pmm-bitmap-free-stale.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o

build/pmm-bitmap-reserved-missing.elf: build/boot-pmm-bitmap-reserved-missing.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-pmm-bitmap-reserved-missing.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o

build/pmm-bitmap-tail-dirty.elf: build/boot-pmm-bitmap-tail-dirty.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-pmm-bitmap-tail-dirty.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-boot.o

build/pmm-bitmap-noop.elf: build/boot-pmm-bitmap-noop.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-pmm-bitmap-noop.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-dishonest-boot.o

build/pmm-bitmap-%-multiboot.elf: build/pmm-bitmap-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-pmm-bitmap-hw: build/pmm-bitmap-hw-multiboot.elf build/pmm-bitmap-free-stale-multiboot.elf build/pmm-bitmap-reserved-missing-multiboot.elf build/pmm-bitmap-tail-dirty-multiboot.elf build/pmm-bitmap-noop-multiboot.elf
	@set -eu; a=$$(mktemp build/.pmm-bitmap-qemu-a.XXXXXX); b=$$(mktemp build/.pmm-bitmap-qemu-b.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$a" build/pmm-bitmap-integrity.o /dev/null; objcopy --dump-section .text="$$b" build/pmm-bitmap-boot.o /dev/null; cmp "$$a" "$$b"; \
	  objcopy --dump-section .text="$$a" build/pmm-bitmap-unsafe.o /dev/null; objcopy --dump-section .text="$$b" build/pmm-bitmap-dishonest-boot.o /dev/null; cmp "$$a" "$$b"
	timeout 180 $(PYTHON) tests/test_pmm_bitmap_qemu.py --qemu "$(QEMU)"

# Actual pinned HIA Core v8 native ELF64 x86-64 executable-header admission.
# This is only a byte-level, caller-supplied image gate, not execve/ELF loading.
.PHONY: test-elf64-exec-admit

build/elf64-exec-admit.o: src/elf64_exec_admit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-native.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-exec-admit.so: build/elf64-exec-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-exec-unsafe.o: tests/negative/elf64_exec_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-exec-unsafe.so: build/elf64-exec-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-exec-admit: build/elf64-exec-admit.so build/elf64-exec-unsafe.so
	timeout 90 $(PYTHON) tests/test_elf64_exec_admit.py build/elf64-exec-admit.so --object build/elf64-exec-admit.o
	$(PYTHON) tests/test_elf64_exec_admit.py build/elf64-exec-unsafe.so --expect-unsafe
	@set -eu; compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	a=$$(mktemp build/.elf64-repro1.XXXXXX); b=$$(mktemp build/.elf64-repro2.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$$compiler" < src/elf64_exec_admit.hepta > "$$a"; \
	env -i PATH='' "$$compiler" < src/elf64_exec_admit.hepta > "$$b"; \
	cmp build/elf64-exec-admit.o "$$a"; cmp "$$a" "$$b"

# Genuine native HIA Core v8 ELF64 PT_LOAD file and virtual-span checks.
# This is a restricted, standalone admission component, not an ELF loader.
.PHONY: test-elf64-load-segments

# Compile under the same empty-PATH contract as the independent two-pass
# reproduction below. This object is used by both host native and live QEMU.
build/elf64-load-segments.o: src/elf64_load_segments.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-load-native.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	env -i PATH='' "$$compiler" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-load-segments.so: build/elf64-load-segments.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-load-unsafe.o: tests/negative/elf64_load_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-load-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-load-unsafe.so: build/elf64-load-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-load-segments: build/elf64-load-segments.so build/elf64-load-unsafe.so
	timeout 90 $(PYTHON) tests/test_elf64_load_segments.py build/elf64-load-segments.so --object build/elf64-load-segments.o
	$(PYTHON) tests/test_elf64_load_segments.py build/elf64-load-unsafe.so --expect-unsafe
	@set -eu; compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	a=$$(mktemp build/.elf64-load-repro1.XXXXXX); b=$$(mktemp build/.elf64-load-repro2.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$$compiler" < src/elf64_load_segments.hepta > "$$a"; \
	env -i PATH='' "$$compiler" < src/elf64_load_segments.hepta > "$$b"; \
	cmp build/elf64-load-segments.o "$$a"; cmp "$$a" "$$b"

# Genuine native HIA selected PT_LOAD to page-fill plan, no trusted caller fields.
.PHONY: test-elf64-page-plan

build/elf64-page-plan.o: src/elf64_page_plan.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-plan-native.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-page-plan.so: build/elf64-page-plan.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-page-plan-unsafe.o: tests/negative/elf64_page_plan_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-plan-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-page-plan-unsafe.so: build/elf64-page-plan-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-page-plan: build/elf64-page-plan.so build/elf64-page-plan-unsafe.so build/elf64-page-fill.so
	timeout 90 $(PYTHON) tests/test_elf64_page_plan.py build/elf64-page-plan.so --object build/elf64-page-plan.o --fill build/elf64-page-fill.so
	$(PYTHON) tests/test_elf64_page_plan.py build/elf64-page-plan-unsafe.so --expect-unsafe
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_page_plan.hepta > build/elf64-page-plan-repro-a.o
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_page_plan.hepta > build/elf64-page-plan-repro-b.o
	cmp build/elf64-page-plan.o build/elf64-page-plan-repro-a.o
	cmp build/elf64-page-plan-repro-a.o build/elf64-page-plan-repro-b.o

# Native HIA ELF64 per-page segment bytes and BSS zeroing. A test component,
# not a general loader or an authorized page-table operation.
.PHONY: test-elf64-page-fill

build/elf64-page-fill.o: src/elf64_page_fill.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-page-fill.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-page-fill.so: build/elf64-page-fill.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-page-fill-unsafe.o: tests/negative/elf64_page_fill_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf64-page-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-page-fill-unsafe.so: build/elf64-page-fill-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-page-fill: build/elf64-page-fill.so build/elf64-page-fill-unsafe.so
	timeout 90 $(PYTHON) tests/test_elf64_page_fill.py build/elf64-page-fill.so --object build/elf64-page-fill.o
	$(PYTHON) tests/test_elf64_page_fill.py build/elf64-page-fill-unsafe.so --expect-unsafe
	@set -eu; compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	a=$$(mktemp build/.elf64-page-repro1.XXXXXX); b=$$(mktemp build/.elf64-page-repro2.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$$compiler" < src/elf64_page_fill.hepta > "$$a"; \
	env -i PATH='' "$$compiler" < src/elf64_page_fill.hepta > "$$b"; \
	cmp build/elf64-page-fill.o "$$a"; cmp "$$a" "$$b"

# Isolated QEMU physical-frame ELF file/BSS materialization, original HIA .text.
# Privileged bootstrap, PMM coordination, source fixture and oracle are NON-HIA.
.PHONY: test-elf64-page-hw
build/elf64-page-fill-boot.o: build/elf64-page-fill.o
	objcopy --redefine-sym f0=elf_page_f0 "$<" "$@"
build/elf64-page-fill-dishonest-boot.o: build/elf64-page-fill-unsafe.o
	objcopy --redefine-sym f0=elf_page_f0 "$<" "$@"

build/boot-elf-page-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PAGE_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-page-truncated.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PAGE_HW=1 -DHEPTAKERNEL_TEST_ELF_PAGE_TRUNCATED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-page-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PAGE_HW=1 -DHEPTAKERNEL_TEST_ELF_PAGE_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-page-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PAGE_HW=1 -DHEPTAKERNEL_TEST_ELF_PAGE_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

ELF_PAGE_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT)
build/elf-page-hw.elf: build/boot-elf-page-hw.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-page-hw.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o
build/elf-page-truncated.elf: build/boot-elf-page-truncated.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-page-truncated.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o
build/elf-page-noop.elf: build/boot-elf-page-noop.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-page-noop.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-dishonest-boot.o
build/elf-page-decoy.elf: build/boot-elf-page-decoy.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-page-decoy.o $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o
build/elf-page-%-multiboot.elf: build/elf-page-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-elf64-page-hw: build/elf-page-hw-multiboot.elf build/elf-page-truncated-multiboot.elf build/elf-page-noop-multiboot.elf build/elf-page-decoy-multiboot.elf
	@set -eu; a=$$(mktemp build/.elf-page-original.XXXXXX); b=$$(mktemp build/.elf-page-native.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  objcopy --dump-section .text="$$a" build/elf64-page-fill.o /dev/null; \
	  objcopy --dump-section .text="$$b" build/elf64-page-fill-boot.o /dev/null; cmp "$$a" "$$b"; \
	  objcopy --dump-section .text="$$a" build/elf64-page-fill-unsafe.o /dev/null; \
	  objcopy --dump-section .text="$$b" build/elf64-page-fill-dishonest-boot.o /dev/null; cmp "$$a" "$$b"
	timeout 160 $(PYTHON) tests/test_elf64_page_fill_qemu.py --qemu "$(QEMU)"


# Native HIA bounded exact-byte snapshot equality; reference provenance is external.
.PHONY: test-elf64-snapshot
build/elf64-snapshot.o: src/elf64_snapshot_equal.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf-snapshot.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	env -i PATH='' "$$compiler" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-snapshot.so: build/elf64-snapshot.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-snapshot-unsafe.o: tests/negative/elf64_snapshot_always_equal.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf-snapshot-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-snapshot-unsafe.so: build/elf64-snapshot-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-snapshot: build/elf64-snapshot.so build/elf64-snapshot-unsafe.so
	timeout 90 $(PYTHON) tests/test_elf64_snapshot_equal.py build/elf64-snapshot.so --object build/elf64-snapshot.o
	$(PYTHON) tests/test_elf64_snapshot_equal.py build/elf64-snapshot-unsafe.so --expect-unsafe
	@set -eu; a=$$(mktemp build/.snapshot-repro-a.XXXXXX); b=$$(mktemp build/.snapshot-repro-b.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_snapshot_equal.hepta > "$$a"; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_snapshot_equal.hepta > "$$b"; \
	cmp build/elf64-snapshot.o "$$a"; cmp "$$a" "$$b"

# The unchanged, genuine native HIA page-plan .text is linked into the
# isolated E820/PMM QEMU observer and coupled to the genuine HIA page filler.
# Non-HIA boot.S remains a test fixture, never a HIA privilege backend.
.PHONY: test-elf64-page-plan-hw
build/elf64-page-plan-boot.o: build/elf64-page-plan.o
	objcopy --redefine-sym f0=elf_plan_f0 "$<" "$@"
build/elf64-page-plan-dishonest-boot.o: build/elf64-page-plan-unsafe.o
	objcopy --redefine-sym f0=elf_plan_f0 "$<" "$@"
# Reuse byte-identical locked HIA full-file ELF layout checker, not a
# bridge-side PHDR substitute. The alternate object is deliberately dishonest.
build/elf64-load-boot.o: build/elf64-load-segments.o
	objcopy --redefine-sym f0=elf_layout_f0 "$<" "$@"
build/elf64-load-dishonest-boot.o: build/elf64-load-unsafe.o
	objcopy --redefine-sym f0=elf_layout_f0 "$<" "$@"
build/elf64-snapshot-boot.o: build/elf64-snapshot.o
	objcopy --redefine-sym f0=elf_snapshot_f0 "$<" "$@"
build/elf64-snapshot-dishonest-boot.o: build/elf64-snapshot-unsafe.o
	objcopy --redefine-sym f0=elf_snapshot_f0 "$<" "$@"
build/elf64-stage-boot.o: build/elf64-stage.o
	objcopy --redefine-sym f0=elf_stage_f0 "$<" "$@"
build/elf64-stage-dishonest-boot.o: build/elf64-stage-unsafe.o
	objcopy --redefine-sym f0=elf_stage_f0 "$<" "$@"

build/boot-elf-plan-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-invalid.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_PLAN_INVALID=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_PLAN_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_PLAN_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-overlap.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_LAYOUT_OVERLAP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-layout-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_LAYOUT_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-snapshot-mutated.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_SNAPSHOT_MUTATED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-snapshot-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_SNAPSHOT_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-stage-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_STAGE_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-stage-corrupt.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_STAGE_CORRUPT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-plan-source-isolated.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_PLAN_HW=1 -DHEPTAKERNEL_TEST_ELF_SOURCE_ISOLATED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

ELF_PLAN_HW_SUPPORT := $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o build/elf64-snapshot-boot.o build/elf64-stage-boot.o
ELF_PLAN_HW_LIAR_SUPPORT := $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o build/elf64-snapshot-dishonest-boot.o build/elf64-stage-boot.o
ELF_PLAN_HW_STAGE_LIAR_SUPPORT := $(ELF_PAGE_HW_SUPPORT) build/elf64-page-fill-boot.o build/elf64-snapshot-boot.o build/elf64-stage-dishonest-boot.o
build/elf-plan-hw.elf: build/boot-elf-plan-hw.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-hw.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-invalid.elf: build/boot-elf-plan-invalid.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-invalid.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-noop.elf: build/boot-elf-plan-noop.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-noop.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-dishonest-boot.o
build/elf-plan-decoy.elf: build/boot-elf-plan-decoy.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-decoy.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-overlap.elf: build/boot-elf-plan-overlap.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-overlap.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-layout-liar.elf: build/boot-elf-plan-layout-liar.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-dishonest-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-layout-liar.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-dishonest-boot.o build/elf64-page-plan-boot.o
build/elf-plan-snapshot-mutated.elf: build/boot-elf-plan-snapshot-mutated.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-snapshot-mutated.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-snapshot-liar.elf: build/boot-elf-plan-snapshot-liar.o $(ELF_PLAN_HW_LIAR_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-snapshot-liar.o $(ELF_PLAN_HW_LIAR_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-stage-noop.elf: build/boot-elf-plan-stage-noop.o $(ELF_PLAN_HW_STAGE_LIAR_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-stage-noop.o $(ELF_PLAN_HW_STAGE_LIAR_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-stage-corrupt.elf: build/boot-elf-plan-stage-corrupt.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-stage-corrupt.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-source-isolated.elf: build/boot-elf-plan-source-isolated.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-elf-plan-source-isolated.o $(ELF_PLAN_HW_SUPPORT) build/elf64-load-boot.o build/elf64-page-plan-boot.o
build/elf-plan-%-multiboot.elf: build/elf-plan-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-elf64-page-plan-hw: test-elf64-stage test-elf64-snapshot test-elf64-load-segments build/elf-plan-stage-noop-multiboot.elf build/elf-plan-stage-corrupt-multiboot.elf build/elf-plan-source-isolated-multiboot.elf build/elf-plan-snapshot-mutated-multiboot.elf build/elf-plan-snapshot-liar-multiboot.elf build/elf-plan-hw-multiboot.elf build/elf-plan-invalid-multiboot.elf build/elf-plan-noop-multiboot.elf build/elf-plan-decoy-multiboot.elf build/elf-plan-overlap-multiboot.elf build/elf-plan-layout-liar-multiboot.elf
	@set -eu; a=$$(mktemp build/.elf-plan-text-a.XXXXXX); b=$$(mktemp build/.elf-plan-text-b.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  sha256sum build/elf64-page-plan.o build/elf64-page-plan-unsafe.o \
	    build/elf64-load-segments.o build/elf64-load-unsafe.o \
	    build/elf64-snapshot.o build/elf64-snapshot-unsafe.o build/elf64-stage.o build/elf64-stage-unsafe.o > build/elf-plan-native-inputs.sha256; \
	  objcopy -O binary --only-section=.text build/elf64-page-plan.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-page-plan-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-page-plan-unsafe.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-page-plan-dishonest-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-load-segments.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-load-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-load-unsafe.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-load-dishonest-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-snapshot.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-snapshot-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-snapshot-unsafe.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-snapshot-dishonest-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-stage.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-stage-boot.o "$$b"; cmp "$$a" "$$b"; \
	  objcopy -O binary --only-section=.text build/elf64-stage-unsafe.o "$$a"; \
	  objcopy -O binary --only-section=.text build/elf64-stage-dishonest-boot.o "$$b"; cmp "$$a" "$$b"; \
	  sha256sum --check build/elf-plan-native-inputs.sha256
	timeout 160 $(PYTHON) tests/test_elf64_page_plan_qemu.py --qemu "$(QEMU)"


# Native HIA copies a bounded ELF byte stream to a caller-owned staging buffer.
# The caller still owes stable input, nonaliasing and exclusive staging ownership.
.PHONY: test-elf64-stage
build/elf64-stage.o: src/elf64_snapshot_stage.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf-stage.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	compiler=$$(command -v "$(HEPTA_COMPILER)"); \
	env -i PATH='' "$$compiler" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-stage.so: build/elf64-stage.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/elf64-stage-unsafe.o: tests/negative/elf64_snapshot_stage_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.elf-stage-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/elf64-stage-unsafe.so: build/elf64-stage-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-elf64-stage: build/elf64-stage.so build/elf64-stage-unsafe.so
	timeout 90 $(PYTHON) tests/test_elf64_snapshot_stage.py build/elf64-stage.so --object build/elf64-stage.o
	$(PYTHON) tests/test_elf64_snapshot_stage.py build/elf64-stage-unsafe.so --expect-unsafe
	@set -eu; a=$$(mktemp build/.stage-repro-a.XXXXXX); b=$$(mktemp build/.stage-repro-b.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_snapshot_stage.hepta > "$$a"; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/elf64_snapshot_stage.hepta > "$$b"; \
	cmp build/elf64-stage.o "$$a"; cmp "$$a" "$$b"

test: test-elf64-stage
test: test-x86-sysret-admit

# Restricted genuine HIA x86-64 SYSCALL entry MSR tuple admission.
# These are caller-supplied snapshots, NOT privileged RDMSR/WRMSR/SYSCALL.
.PHONY: test-x86-syscall-msr-admit
build/x86-syscall-msr-admit.o: src/x86_syscall_msr_admit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-msr.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-syscall-msr-admit.so: build/x86-syscall-msr-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-syscall-msr-unsafe.o: tests/negative/x86_syscall_msr_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-msr-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-syscall-msr-unsafe.so: build/x86-syscall-msr-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-syscall-msr-admit: build/x86-syscall-msr-admit.so build/x86-syscall-msr-unsafe.so
	@set -eu; a=$$(mktemp build/.syscall-msr-byte-a.XXXXXX); b=$$(mktemp build/.syscall-msr-byte-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_msr_admit.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_msr_admit.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-syscall-msr-admit.o
	timeout 90 $(PYTHON) tests/test_x86_syscall_msr_admit.py build/x86-syscall-msr-admit.so --object build/x86-syscall-msr-admit.o
	$(PYTHON) tests/test_x86_syscall_msr_admit.py build/x86-syscall-msr-unsafe.so --expect-unsafe

test: test-x86-syscall-msr-admit


# HIA native single-owner two-leaf PTE preflight: all validation before either store.
.PHONY: test-x86-pt-pair
build/x86-pt-pair.o: src/x86_pt_pair_commit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-pair.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-pt-pair.so: build/x86-pt-pair.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-pt-pair-unsafe.o: tests/negative/x86_pt_pair_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-pair-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-pt-pair-unsafe.so: build/x86-pt-pair-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-pt-pair: build/x86-pt-pair.so build/x86-pt-pair-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_pair_commit.py build/x86-pt-pair.so --object build/x86-pt-pair.o
	$(PYTHON) tests/test_x86_pt_pair_commit.py build/x86-pt-pair-unsafe.so --expect-unsafe
	@set -eu; a=$$(mktemp build/.pt-pair-a.XXXXXX); b=$$(mktemp build/.pt-pair-b.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/x86_pt_pair_commit.hepta > "$$a"; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/x86_pt_pair_commit.hepta > "$$b"; \
	cmp build/x86-pt-pair.o "$$a"; cmp "$$a" "$$b"


# Real isolated x86-64 hardware experiment: native HIA PTE pair commits
# two different physical pages. Only the observer supplies CR3/PDE effects.
.PHONY: test-pt-pair-hw
build/pt-pair-boot.o: build/x86-pt-pair.o
	objcopy --redefine-sym f0=pt_pair_f0 "$<" "$@"
build/pt-pair-unsafe-boot.o: build/x86-pt-pair-unsafe.o
	objcopy --redefine-sym f0=pt_pair_f0 "$<" "$@"
build/boot-pt-pair-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PAIR_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-pt-pair-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PAIR_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-pt-pair-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_PAIR_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
PT_PAIR_HW_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
build/pt-pair-hw.elf: build/boot-pt-pair-hw.o $(PT_PAIR_HW_SUPPORT) build/pt-pair-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_PAIR_HW_SUPPORT) build/pt-pair-boot.o
build/pt-pair-stale.elf: build/boot-pt-pair-stale.o $(PT_PAIR_HW_SUPPORT) build/pt-pair-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_PAIR_HW_SUPPORT) build/pt-pair-boot.o
build/pt-pair-liar.elf: build/boot-pt-pair-liar.o $(PT_PAIR_HW_SUPPORT) build/pt-pair-unsafe-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_PAIR_HW_SUPPORT) build/pt-pair-unsafe-boot.o
build/pt-pair-%-multiboot.elf: build/pt-pair-%.elf
	objcopy -O elf32-i386 "$<" "$@"
test-pt-pair-hw: build/pt-pair-hw-multiboot.elf build/pt-pair-stale-multiboot.elf build/pt-pair-liar-multiboot.elf
	$(PYTHON) tests/test_x86_pt_pair_qemu.py --qemu "$(QEMU)"

test: test-pt-pair-hw
test-boot: test-pt-pair-hw

# Genuine HIA offline shadow 4KiB table construction; no live parent publication.
.PHONY: test-x86-pt-pair-shadow
build/x86-pt-pair-shadow.o: src/x86_pt_pair_shadow.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-pair-shadow.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-pt-pair-shadow.so: build/x86-pt-pair-shadow.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-pt-pair-shadow-unsafe.o: tests/negative/x86_pt_pair_shadow_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-pt-pair-shadow-unsafe.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-pt-pair-shadow-unsafe.so: build/x86-pt-pair-shadow-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-pt-pair-shadow: build/x86-pt-pair-shadow.so build/x86-pt-pair-shadow-unsafe.so
	timeout 90 $(PYTHON) tests/test_x86_pt_pair_shadow.py build/x86-pt-pair-shadow.so --object build/x86-pt-pair-shadow.o
	$(PYTHON) tests/test_x86_pt_pair_shadow.py build/x86-pt-pair-shadow-unsafe.so --expect-unsafe
	@set -eu; a=$$(mktemp build/.pair-shadow-a.XXXXXX); b=$$(mktemp build/.pair-shadow-b.XXXXXX); \
	trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/x86_pt_pair_shadow.hepta > "$$a"; \
	env -i PATH='' "$(HEPTA_COMPILER)" < src/x86_pt_pair_shadow.hepta > "$$b"; \
	cmp build/x86-pt-pair-shadow.o "$$a"; cmp "$$a" "$$b"

test: test-x86-pt-pair-shadow

# Genuine Core v8 HIA constructs a separate 4KiB table before a NON-HIA
# single parent PDE publish; test all QEMU failure paths independently.
.PHONY: test-pt-shadow-hw
build/pt-shadow-boot.o: build/x86-pt-pair-shadow.o
	objcopy --redefine-sym f0=pt_shadow_f0 "$<" "$@"
build/pt-shadow-unsafe-boot.o: build/x86-pt-pair-shadow-unsafe.o
	objcopy --redefine-sym f0=pt_shadow_f0 "$<" "$@"
build/boot-pt-shadow-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_SHADOW_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-pt-shadow-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_SHADOW_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-pt-shadow-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_SHADOW_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-pt-shadow-tamper.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PT_SHADOW_TAMPER=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
PT_SHADOW_HW_SUPPORT := $(PT_PAIR_HW_SUPPORT)
build/pt-shadow-hw.elf: build/boot-pt-shadow-hw.o $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o
build/pt-shadow-stale.elf: build/boot-pt-shadow-stale.o $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o
build/pt-shadow-liar.elf: build/boot-pt-shadow-liar.o $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-unsafe-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-unsafe-boot.o
build/pt-shadow-tamper.elf: build/boot-pt-shadow-tamper.o $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o
build/pt-shadow-%-multiboot.elf: build/pt-shadow-%.elf
	objcopy -O elf32-i386 "$<" "$@"
test-pt-shadow-hw: build/pt-shadow-hw-multiboot.elf build/pt-shadow-stale-multiboot.elf build/pt-shadow-liar-multiboot.elf build/pt-shadow-tamper-multiboot.elf
	$(PYTHON) tests/test_x86_pt_shadow_qemu.py --qemu "$(QEMU)"
test: test-pt-shadow-hw
test-boot: test-pt-shadow-hw

# Shadow leaf table publish preflight: PMM occupancy, frame geometry and parent word.
# No CRx operation, atomic compare/exchange, or authenticated owner in this stage.
build/x86-shadow-frame-admit.o: src/x86_shadow_frame_admit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.shadow-owner.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; \
	test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-shadow-frame-admit.so: build/x86-shadow-frame-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-shadow-frame-admit-unsafe.o: tests/negative/x86_shadow_frame_admit_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")

build/x86-shadow-frame-admit-unsafe.so: build/x86-shadow-frame-admit-unsafe.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

.PHONY: test-x86-shadow-frame-admit
test-x86-shadow-frame-admit: build/x86-shadow-frame-admit.so build/x86-shadow-frame-admit-unsafe.so
	@set -eu; tmp=$$(mktemp build/.shadow-owner-identity.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_shadow_frame_admit.hepta > "$$tmp"; \
	cmp "$$tmp" build/x86-shadow-frame-admit.o
	timeout 90 $(PYTHON) tests/test_x86_shadow_frame_admit.py build/x86-shadow-frame-admit.so --object build/x86-shadow-frame-admit.o
	$(PYTHON) tests/test_x86_shadow_frame_admit.py build/x86-shadow-frame-admit-unsafe.so --expect-unsafe

# End-to-end QEMU frame-owner preflight on two ACTUALLY HIA-allocated pages.
# HIA constructs the offline shadow, HIA verifies the current PMM snapshot
# and only the expressly non-HIA isolated bridge performs PDE/CR3 publication.
.PHONY: test-shadow-owner-hw
build/shadow-owner-admit-boot.o: build/x86-shadow-frame-admit.o
	objcopy --redefine-sym f0=shadow_admit_f0 "$<" "$@"
build/shadow-owner-admit-unsafe-boot.o: build/x86-shadow-frame-admit-unsafe.o
	objcopy --redefine-sym f0=shadow_admit_f0 "$<" "$@"
build/boot-shadow-owner-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-bitmap.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_BITMAP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-recheck.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_RECHECK=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-free-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_FREE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-free-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_FREE_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-post-tail.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_POST_TAIL=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-shadow-owner-post-balanced.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SHADOW_OWNER_POST_BALANCED=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

SHADOW_OWNER_HW_SUPPORT := $(PT_SHADOW_HW_SUPPORT) build/pt-shadow-boot.o
SHADOW_OWNER_PMM_CHECK := build/pmm-bitmap-boot.o
build/shadow-owner-hw.elf: build/boot-shadow-owner-hw.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-stale.elf: build/boot-shadow-owner-stale.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-bitmap.elf: build/boot-shadow-owner-bitmap.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-recheck.elf: build/boot-shadow-owner-recheck.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-liar.elf: build/boot-shadow-owner-liar.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-unsafe-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-unsafe-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-free-stale.elf: build/boot-shadow-owner-free-stale.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-free-liar.elf: build/boot-shadow-owner-free-liar.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o build/pmm-bitmap-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o build/pmm-bitmap-dishonest-boot.o
build/shadow-owner-post-tail.elf: build/boot-shadow-owner-post-tail.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-post-balanced.elf: build/boot-shadow-owner-post-balanced.o $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" $< $(SHADOW_OWNER_HW_SUPPORT) build/shadow-owner-admit-boot.o $(SHADOW_OWNER_PMM_CHECK)
build/shadow-owner-%-multiboot.elf: build/shadow-owner-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-shadow-owner-hw: build/shadow-owner-hw-multiboot.elf build/shadow-owner-stale-multiboot.elf build/shadow-owner-liar-multiboot.elf build/shadow-owner-bitmap-multiboot.elf build/shadow-owner-recheck-multiboot.elf build/shadow-owner-free-stale-multiboot.elf build/shadow-owner-free-liar-multiboot.elf build/shadow-owner-post-tail-multiboot.elf build/shadow-owner-post-balanced-multiboot.elf
	$(PYTHON) tests/test_x86_shadow_owner_qemu.py --qemu "$(QEMU)"

test: test-shadow-owner-hw
test-boot: test-shadow-owner-hw

# Restricted native HIA preflight for a candidate x86-64 SYSRETQ return.
# This never emits SYSRETQ or changes the CPU privilege level.
.PHONY: test-x86-sysret-admit
build/x86-sysret-admit.o: src/x86_sysret_admit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-sysret.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-sysret-admit.so: build/x86-sysret-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-sysret-allow-all.o: tests/negative/x86_sysret_allow_all.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.x86-sysret-negative.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-sysret-allow-all.so: build/x86-sysret-allow-all.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-sysret-admit: build/x86-sysret-admit.so build/x86-sysret-allow-all.so
	@set -eu; a=$$(mktemp build/.sysret-identity-a.XXXXXX); b=$$(mktemp build/.sysret-identity-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_sysret_admit.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_sysret_admit.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-sysret-admit.o
	timeout 90 $(PYTHON) tests/test_x86_sysret_admit.py build/x86-sysret-admit.so --object build/x86-sysret-admit.o
	$(PYTHON) tests/test_x86_sysret_admit.py build/x86-sysret-allow-all.so --expect-unsafe

# HIA-native SYSRET64 user-code GDT descriptor (0x40) with independent
# oracle. Privileged WRMSR and SYSRETQ are strictly NON-HIA QEMU fixtures.
.PHONY: test-x86-sysret-gdt
build/x86-sysret-gdt.o: src/x86_sysret_gdt.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.sysret-gdt.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-sysret-gdt.so: build/x86-sysret-gdt.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/x86-sysret-gdt-noop.o: tests/negative/x86_sysret_gdt_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.sysret-gdt-noop.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"

build/x86-sysret-gdt-noop.so: build/x86-sysret-gdt-noop.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

test-x86-sysret-gdt: build/x86-sysret-gdt.so build/x86-sysret-gdt-noop.so
	@set -eu; a=$$(mktemp build/.sysret-gdt-identity-a.XXXXXX); b=$$(mktemp build/.sysret-gdt-identity-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_sysret_gdt.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_sysret_gdt.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-sysret-gdt.o
	timeout 90 $(PYTHON) tests/test_x86_sysret_gdt.py build/x86-sysret-gdt.so --object build/x86-sysret-gdt.o
	$(PYTHON) tests/test_x86_sysret_gdt.py build/x86-sysret-gdt-noop.so --expect-unsafe

build/sysret-gdt-boot.o: build/x86-sysret-gdt.o
	objcopy --redefine-sym f0=sysret_gdt_f0 "$<" "$@"

build/sysret-admit-boot.o: build/x86-sysret-admit.o
	objcopy --redefine-sym sysret_admit=sysret_admit_f0 "$<" "$@"

build/boot-sysret-ring3.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSRET_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-sysret-gdt-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSRET_GDT_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-sysret-rflags-bit3.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSRET_RING3=1 -DHEPTAKERNEL_TEST_SYSRET_RFLAGS_BIT3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

SYSRET_RING3_BOOT_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o build/pde-2m-boot.o build/upper-user-boot.o build/sysret-gdt-boot.o build/sysret-admit-boot.o

build/sysret-ring3-multiboot.elf: build/boot-sysret-ring3.o $(SYSRET_RING3_BOOT_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/sysret-ring3.elf "$<" $(SYSRET_RING3_BOOT_SUPPORT)
	objcopy -O elf32-i386 build/sysret-ring3.elf "$@"

build/sysret-gdt-stale-multiboot.elf: build/boot-sysret-gdt-stale.o $(SYSRET_RING3_BOOT_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/sysret-gdt-stale.elf "$<" $(SYSRET_RING3_BOOT_SUPPORT)
	objcopy -O elf32-i386 build/sysret-gdt-stale.elf "$@"

build/sysret-rflags-bit3-multiboot.elf: build/boot-sysret-rflags-bit3.o $(SYSRET_RING3_BOOT_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/sysret-rflags-bit3.elf "$<" $(SYSRET_RING3_BOOT_SUPPORT)
	objcopy -O elf32-i386 build/sysret-rflags-bit3.elf "$@"

test: test-x86-sysret-gdt
test-boot: build/sysret-ring3-multiboot.elf build/sysret-gdt-stale-multiboot.elf build/sysret-rflags-bit3-multiboot.elf

# Pinned HIA SYSRET/MSR gates participate in an isolated QEMU SYSCALL probe.
# Assembly remains an explicitly NON-HIA privileged entry/return fixture.
.PHONY: test-x86-syscall-hw
build/syscall-msr-boot.o: build/x86-syscall-msr-admit.o
	objcopy --redefine-sym syscall_msr_admit=syscall_msr_admit_f0 "$<" "$@"

build/boot-syscall-roundtrip.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/boot-syscall-msr-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_MSR_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

SYSCALL_HW_SUPPORT := $(SYSRET_RING3_BOOT_SUPPORT) build/syscall-msr-boot.o build/syscall-stack-boot.o build/syscall-return-frame-boot.o

build/syscall-roundtrip-multiboot.elf: build/boot-syscall-roundtrip.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-roundtrip.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-roundtrip.elf "$@"

build/syscall-msr-stale-multiboot.elf: build/boot-syscall-msr-stale.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-msr-stale.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-msr-stale.elf "$@"

test-boot: build/syscall-roundtrip-multiboot.elf build/syscall-msr-stale-multiboot.elf
test-x86-syscall-hw: build/syscall-roundtrip-multiboot.elf build/syscall-msr-stale-multiboot.elf

# Restrained HIA-native admission of a single-CPU syscall supervisor stack.
# This is NOT a privileged instruction or Linux syscall implementation.
.PHONY: test-x86-syscall-stack
build/x86-syscall-stack-admit.o: src/x86_syscall_stack_admit.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-stack.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-syscall-stack-admit.so: build/x86-syscall-stack-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-syscall-stack-liar.o: tests/negative/x86_syscall_stack_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-syscall-stack-liar.so: build/x86-syscall-stack-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-syscall-stack: build/x86-syscall-stack-admit.so build/x86-syscall-stack-liar.so
	@set -eu; a=$$(mktemp build/.syscall-stack-a.XXXXXX); b=$$(mktemp build/.syscall-stack-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_stack_admit.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_stack_admit.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-syscall-stack-admit.o
	timeout 90 $(PYTHON) tests/test_x86_syscall_stack_admit.py build/x86-syscall-stack-admit.so --object build/x86-syscall-stack-admit.o
	$(PYTHON) tests/test_x86_syscall_stack_admit.py build/x86-syscall-stack-liar.so --expect-unsafe
test: test-x86-syscall-stack

build/syscall-stack-boot.o: build/x86-syscall-stack-admit.o
	objcopy --redefine-sym syscall_stack_admit=syscall_stack_admit_f0 "$<" "$@"
build/boot-syscall-stack-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_STACK_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-stack-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_STACK_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/syscall-stack-stale-multiboot.elf: build/boot-syscall-stack-stale.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-stack-stale.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-stack-stale.elf "$@"
build/syscall-stack-bypass-multiboot.elf: build/boot-syscall-stack-bypass.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-stack-bypass.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-stack-bypass.elf "$@"
test-boot: build/syscall-stack-stale-multiboot.elf build/syscall-stack-bypass-multiboot.elf
test-x86-syscall-hw: build/syscall-stack-stale-multiboot.elf build/syscall-stack-bypass-multiboot.elf


# Real original HIA six-word return-frame preflight used by the non-HIA
# hardware bridge. This is NOT privilege lowering or a Linux syscall handler.
.PHONY: test-x86-syscall-return-frame
build/x86-syscall-return-frame.o: src/x86_syscall_return_frame.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-frame.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-syscall-return-frame.so: build/x86-syscall-return-frame.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-syscall-return-frame-liar.o: tests/negative/x86_syscall_return_frame_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-syscall-return-frame-liar.so: build/x86-syscall-return-frame-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-syscall-return-frame: build/x86-syscall-return-frame.so build/x86-syscall-return-frame-liar.so
	@set -eu; a=$$(mktemp build/.frame-a.XXXXXX); b=$$(mktemp build/.frame-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_return_frame.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_return_frame.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-syscall-return-frame.o
	timeout 90 $(PYTHON) tests/test_x86_syscall_return_frame.py build/x86-syscall-return-frame.so --object build/x86-syscall-return-frame.o
	$(PYTHON) tests/test_x86_syscall_return_frame.py build/x86-syscall-return-frame-liar.so --expect-unsafe
test: test-x86-syscall-return-frame

build/syscall-return-frame-boot.o: build/x86-syscall-return-frame.o
	objcopy --redefine-sym syscall_return_frame_admit=syscall_return_frame_admit_f0 "$<" "$@"

build/boot-syscall-frame-rcx-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_FRAME_RCX_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-frame-r11-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_FRAME_R11_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-frame-rsp-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_FRAME_RSP_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/syscall-frame-rcx-stale-multiboot.elf: build/boot-syscall-frame-rcx-stale.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-frame-rcx-stale.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-frame-rcx-stale.elf "$@"
build/syscall-frame-r11-stale-multiboot.elf: build/boot-syscall-frame-r11-stale.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-frame-r11-stale.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-frame-r11-stale.elf "$@"
build/syscall-frame-rsp-stale-multiboot.elf: build/boot-syscall-frame-rsp-stale.o $(SYSCALL_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-frame-rsp-stale.elf "$<" $(SYSCALL_HW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-frame-rsp-stale.elf "$@"
test-boot: build/syscall-frame-rcx-stale-multiboot.elf build/syscall-frame-r11-stale-multiboot.elf build/syscall-frame-rsp-stale-multiboot.elf
test-x86-syscall-hw: build/syscall-frame-rcx-stale-multiboot.elf build/syscall-frame-r11-stale-multiboot.elf build/syscall-frame-rsp-stale-multiboot.elf

# One genuine Core v8 HIA x86-64 getpid (39) return-value implementation
# for an isolated single-task CPL3 SYSCALL fixture. Task identity is supplied.
# Unknown numbers produce -ENOSYS and receive zero Linux ABI closure credit.
.PHONY: test-x86-syscall-one-task
build/x86-syscall-one-task.o: src/x86_syscall_one_task.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-one-task.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-syscall-one-task.so: build/x86-syscall-one-task.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-syscall-one-task-liar.o: tests/negative/x86_syscall_one_task_always_pid.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-syscall-one-task-liar.so: build/x86-syscall-one-task-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-syscall-one-task: build/x86-syscall-one-task.so build/x86-syscall-one-task-liar.so
	@set -eu; a=$$(mktemp build/.one-task-a.XXXXXX); b=$$(mktemp build/.one-task-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_one_task.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_one_task.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-syscall-one-task.o
	timeout 90 $(PYTHON) tests/test_x86_syscall_one_task.py build/x86-syscall-one-task.so --object build/x86-syscall-one-task.o
	$(PYTHON) tests/test_x86_syscall_one_task.py build/x86-syscall-one-task-liar.so --expect-unsafe

build/syscall-one-task-boot.o: build/x86-syscall-one-task.o
	objcopy --redefine-sym syscall_one_task=syscall_one_task_f0 "$<" "$@"
SYSCALL_ONE_TASK_SUPPORT := $(SYSCALL_HW_SUPPORT) build/syscall-one-task-boot.o
build/boot-syscall-one-task-getpid.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_ONE_TASK=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-one-task-enosys.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_ONE_TASK=1 -DHEPTAKERNEL_TEST_SYSCALL_NR_UNKNOWN=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/syscall-one-task-getpid-multiboot.elf: build/boot-syscall-one-task-getpid.o $(SYSCALL_ONE_TASK_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-one-task-getpid.elf "$<" $(SYSCALL_ONE_TASK_SUPPORT)
	objcopy -O elf32-i386 build/syscall-one-task-getpid.elf "$@"
build/syscall-one-task-enosys-multiboot.elf: build/boot-syscall-one-task-enosys.o $(SYSCALL_ONE_TASK_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-one-task-enosys.elf "$<" $(SYSCALL_ONE_TASK_SUPPORT)
	objcopy -O elf32-i386 build/syscall-one-task-enosys.elf "$@"
test: test-x86-syscall-one-task
test-boot: build/syscall-one-task-getpid-multiboot.elf build/syscall-one-task-enosys-multiboot.elf
test-x86-syscall-hw: build/syscall-one-task-getpid-multiboot.elf build/syscall-one-task-enosys-multiboot.elf

# Native HIA two-record task view: read-only bounds checked syscall results.
.PHONY: test-x86-syscall-task-view
build/x86-syscall-task-view.o: src/x86_syscall_task_view.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.syscall-task-view.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-syscall-task-view.so: build/x86-syscall-task-view.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-syscall-task-view-liar.o: tests/negative/x86_syscall_task_view_always_pid.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,"$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-syscall-task-view-liar.so: build/x86-syscall-task-view-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-syscall-task-view: build/x86-syscall-task-view.so build/x86-syscall-task-view-liar.so
	@set -eu; a=$$(mktemp build/.task-view-a.XXXXXX); b=$$(mktemp build/.task-view-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_task_view.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_syscall_task_view.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-syscall-task-view.o
	timeout 90 $(PYTHON) tests/test_x86_syscall_task_view.py build/x86-syscall-task-view.so --object build/x86-syscall-task-view.o
	$(PYTHON) tests/test_x86_syscall_task_view.py build/x86-syscall-task-view-liar.so --expect-unsafe

test: test-x86-syscall-task-view

# CPL3 SYSCALL(186) -> native Core v8 HIA two-record view -> SYSRETQ.
# The register transition and fixture state source remain NON-HIA boot.S.
build/syscall-task-view-boot.o: build/x86-syscall-task-view.o
	objcopy --redefine-sym f0=syscall_task_view_f0 "$<" "$@"
SYSCALL_TASK_VIEW_SUPPORT := $(SYSCALL_HW_SUPPORT) build/syscall-task-view-boot.o
build/boot-syscall-task-view-tid.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_VIEW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-task-view-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_VIEW=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_BAD_LEADER=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/syscall-task-view-tid-multiboot.elf: build/boot-syscall-task-view-tid.o $(SYSCALL_TASK_VIEW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-task-view-tid.elf "$<" $(SYSCALL_TASK_VIEW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-task-view-tid.elf "$@"
build/syscall-task-view-stale-multiboot.elf: build/boot-syscall-task-view-stale.o $(SYSCALL_TASK_VIEW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-task-view-stale.elf "$<" $(SYSCALL_TASK_VIEW_SUPPORT)
	objcopy -O elf32-i386 build/syscall-task-view-stale.elf "$@"
test-boot: build/syscall-task-view-tid-multiboot.elf build/syscall-task-view-stale-multiboot.elf
test-x86-syscall-hw: build/syscall-task-view-tid-multiboot.elf build/syscall-task-view-stale-multiboot.elf


# Genuine Core v8 HIA single-owner two-slot task lifecycle stage.
# No Linux clone/exit or SMP atomicity; this mutates a bounded test snapshot.
.PHONY: test-x86-task-lifecycle
build/x86-task-lifecycle.o: src/x86_task_lifecycle.hepta | build check-compiler
	@# The pinned independent HIA source verifier diagnoses native backend refusals;
	@# the actual object is still generated only by the pinned native HIA compiler.
	@if test -d .toolchain/hepta; then $(PYTHON) -c 'import sys;sys.path.insert(0,".toolchain/hepta");from hepta.hia_agent_assembly import assemble_program;assemble_program(open("src/x86_task_lifecycle.hepta","rb").read());print("HIA Core source preflight: PASS")'; fi
	@set -eu; tmp=$$(mktemp build/.task-life.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-task-lifecycle.so: build/x86-task-lifecycle.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-task-lifecycle-liar.o: tests/negative/x86_task_lifecycle_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-task-lifecycle-liar.so: build/x86-task-lifecycle-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-task-lifecycle: build/x86-task-lifecycle.so build/x86-task-lifecycle-liar.so build/x86-syscall-task-view.so
	@set -eu; a=$$(mktemp build/.task-life-a.XXXXXX); b=$$(mktemp build/.task-life-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_task_lifecycle.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_task_lifecycle.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-task-lifecycle.o
	timeout 90 $(PYTHON) tests/test_x86_task_lifecycle.py build/x86-task-lifecycle.so --view build/x86-syscall-task-view.so --object build/x86-task-lifecycle.o
	$(PYTHON) tests/test_x86_task_lifecycle.py build/x86-task-lifecycle-liar.so --expect-unsafe
test: test-x86-task-lifecycle

# Genuine original HIA two-slot task writer -> independent HIA view -> real
# PC/Q35 CPL3 SYSCALL/SYSRETQ return. Fixture identities/ownership, CRx/MSR,
# stack transition and exception handler remain explicitly NON-HIA.
build/syscall-task-life-boot.o: build/x86-task-lifecycle.o
	objcopy --redefine-sym f0=syscall_task_lifecycle_f0 "$<" "$@"
SYSCALL_TASK_LIFE_SUPPORT := $(SYSCALL_TASK_VIEW_SUPPORT) build/syscall-task-life-boot.o
build/boot-syscall-task-life-spawn.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_VIEW=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_LIFECYCLE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-task-life-retire.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_VIEW=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_LIFECYCLE=1 -DHEPTAKERNEL_TEST_SYSCALL_LIFE_RETIRE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-syscall-task-life-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_VIEW=1 -DHEPTAKERNEL_TEST_SYSCALL_TASK_LIFECYCLE=1 -DHEPTAKERNEL_TEST_SYSCALL_LIFE_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/syscall-task-life-spawn-multiboot.elf: build/boot-syscall-task-life-spawn.o $(SYSCALL_TASK_LIFE_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-task-life-spawn.elf "$<" $(SYSCALL_TASK_LIFE_SUPPORT)
	objcopy -O elf32-i386 build/syscall-task-life-spawn.elf "$@"
build/syscall-task-life-retire-multiboot.elf: build/boot-syscall-task-life-retire.o $(SYSCALL_TASK_LIFE_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-task-life-retire.elf "$<" $(SYSCALL_TASK_LIFE_SUPPORT)
	objcopy -O elf32-i386 build/syscall-task-life-retire.elf "$@"
build/syscall-task-life-stale-multiboot.elf: build/boot-syscall-task-life-stale.o $(SYSCALL_TASK_LIFE_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o build/syscall-task-life-stale.elf "$<" $(SYSCALL_TASK_LIFE_SUPPORT)
	objcopy -O elf32-i386 build/syscall-task-life-stale.elf "$@"
test-boot: build/syscall-task-life-spawn-multiboot.elf build/syscall-task-life-retire-multiboot.elf build/syscall-task-life-stale-multiboot.elf
test-x86-syscall-hw: build/syscall-task-life-spawn-multiboot.elf build/syscall-task-life-retire-multiboot.elf build/syscall-task-life-stale-multiboot.elf

# Restricted ELF64 native HIA initial-stack materialization; no real execve.
.PHONY: test-elf64-start-stack
build/elf64-start-stack.o: src/elf64_start_stack.hepta | build check-compiler
	@if test -d .toolchain/hepta; then $(PYTHON) -c 'import sys;sys.path.insert(0,".toolchain/hepta");from hepta.hia_agent_assembly import assemble_program;assemble_program(open("src/elf64_start_stack.hepta","rb").read());print("HIA Core source preflight: PASS")'; fi
	@set -eu; tmp=$$(mktemp build/.elf-stack.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/elf64-start-stack.so: build/elf64-start-stack.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/elf64-start-stack-liar.o: tests/negative/elf64_start_stack_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/elf64-start-stack-liar.so: build/elf64-start-stack-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-elf64-start-stack: build/elf64-start-stack.so build/elf64-start-stack-liar.so
	@set -eu; a=$$(mktemp build/.stack-a.XXXXXX); b=$$(mktemp build/.stack-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/elf64_start_stack.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/elf64_start_stack.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/elf64-start-stack.o
	timeout 90 $(PYTHON) tests/test_elf64_start_stack.py build/elf64-start-stack.so --object build/elf64-start-stack.o
	$(PYTHON) tests/test_elf64_start_stack.py build/elf64-start-stack-liar.so --dishonest
test: test-elf64-start-stack

# Original locked HIA ELF64 initial-stack .text against real HIA PMM guest RAM.
# The assembly observer is not HIA; failures are required, not filtered.
build/elf64-start-stack-boot.o: build/elf64-start-stack.o
	objcopy --redefine-sym f0=elf_stack_f0 "$<" "$@"
build/elf64-start-stack-liar-boot.o: build/elf64-start-stack-liar.o
	objcopy --redefine-sym f0=elf_stack_f0 "$<" "$@"
ELF_STACK_HW_SUPPORT := $(PAGE_ZERO_HW_SUPPORT) build/elf64-start-stack-boot.o
build/boot-elf-stack-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-bad-phent.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_BAD_PHENT=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-entry-collision.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_ENTRY_COLLISION=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-phdr-collision.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_PHDR_COLLISION=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/elf-stack-hw.elf: build/boot-elf-stack-hw.o $(ELF_STACK_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_HW_SUPPORT)
build/elf-stack-bad-phent.elf: build/boot-elf-stack-bad-phent.o $(ELF_STACK_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_HW_SUPPORT)
build/elf-stack-entry-collision.elf: build/boot-elf-stack-entry-collision.o $(ELF_STACK_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_HW_SUPPORT)
build/elf-stack-phdr-collision.elf: build/boot-elf-stack-phdr-collision.o $(ELF_STACK_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_HW_SUPPORT)
build/elf-stack-liar.elf: build/boot-elf-stack-liar.o $(PAGE_ZERO_HW_SUPPORT) build/elf64-start-stack-liar-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(PAGE_ZERO_HW_SUPPORT) build/elf64-start-stack-liar-boot.o
build/elf-stack-decoy.elf: build/boot-elf-stack-decoy.o $(ELF_STACK_HW_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_HW_SUPPORT)
build/elf-stack-%-multiboot.elf: build/elf-stack-%.elf
	objcopy -O elf32-i386 "$<" "$@"
.PHONY: test-elf64-stack-hw
test-elf64-stack-hw: test-elf64-start-stack build/elf-stack-hw-multiboot.elf build/elf-stack-bad-phent-multiboot.elf build/elf-stack-entry-collision-multiboot.elf build/elf-stack-phdr-collision-multiboot.elf build/elf-stack-liar-multiboot.elf build/elf-stack-decoy-multiboot.elf
	$(PYTHON) tests/test_elf64_start_stack_qemu.py --qemu "$(QEMU)"
test-boot: test-elf64-stack-hw
test: test-elf64-stack-hw

# Real QEMU CPL3 read of genuine HIA-built ELF64 initial stack.  The
# privilege transitions/user instruction fixture remain expressly non-HIA.
ELF_STACK_RING3_SUPPORT := $(ELF_STACK_HW_SUPPORT) build/pde-2m-boot.o build/upper-user-boot.o build/x86-iret-user-admit.o
build/boot-elf-stack-ring3.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_RING3=1 -DHEPTAKERNEL_TEST_RSP0_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-elf-stack-ring3-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_RING3=1 -DHEPTAKERNEL_TEST_ELF_STACK_RING3_DECOY=1 -DHEPTAKERNEL_TEST_RSP0_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/elf-stack-ring3.elf: build/boot-elf-stack-ring3.o $(ELF_STACK_RING3_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_RING3_SUPPORT)
build/elf-stack-ring3-decoy.elf: build/boot-elf-stack-ring3-decoy.o $(ELF_STACK_RING3_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_RING3_SUPPORT)
.PHONY: test-elf64-stack-ring3
test-elf64-stack-ring3: test-elf64-stack-hw build/elf-stack-ring3-multiboot.elf build/elf-stack-ring3-decoy-multiboot.elf
	$(PYTHON) tests/test_elf64_stack_ring3_qemu.py --qemu "$(QEMU)"
test-boot: test-elf64-stack-ring3
test: test-elf64-stack-ring3

# Restricted Core v8 HIA scalar IRETQ initial-user-frame preflight.
# The actual privilege transition remains in the NON-HIA QEMU bridge.
.PHONY: test-x86-iret-user
build/x86-iret-user-admit.o: src/x86_iret_user_admit.hepta | build check-compiler
	@if test -d .toolchain/hepta; then $(PYTHON) -c 'import sys;sys.path.insert(0,".toolchain/hepta");from hepta.hia_agent_assembly import assemble_program;assemble_program(open("src/x86_iret_user_admit.hepta","rb").read());print("HIA Core source preflight: PASS")'; fi
	@set -eu; tmp=$$(mktemp build/.iret-user.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/x86-iret-user-admit.so: build/x86-iret-user-admit.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/x86-iret-user-admit-liar.o: tests/negative/x86_iret_user_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/x86-iret-user-admit-liar.so: build/x86-iret-user-admit-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-x86-iret-user: build/x86-iret-user-admit.so build/x86-iret-user-admit-liar.so
	@set -eu; a=$$(mktemp build/.iret-user-a.XXXXXX); b=$$(mktemp build/.iret-user-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_iret_user_admit.hepta > "$$a"; \
	env -i PATH= "$(HEPTA_COMPILER)" < src/x86_iret_user_admit.hepta > "$$b"; \
	cmp "$$a" "$$b"; cmp "$$a" build/x86-iret-user-admit.o
	timeout 90 $(PYTHON) tests/test_x86_iret_user_admit.py build/x86-iret-user-admit.so --object build/x86-iret-user-admit.o
	$(PYTHON) tests/test_x86_iret_user_admit.py build/x86-iret-user-admit-liar.so --dishonest
test: test-x86-iret-user

build/boot-elf-stack-ring3-iret-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_RING3=1 -DHEPTAKERNEL_TEST_ELF_STACK_IRET_STALE=1 -DHEPTAKERNEL_TEST_RSP0_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/elf-stack-ring3-iret-stale.elf: build/boot-elf-stack-ring3-iret-stale.o $(ELF_STACK_RING3_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_RING3_SUPPORT)
build/boot-elf-stack-ring3-iret-rflags-bit3.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_ELF_STACK_HW=1 -DHEPTAKERNEL_TEST_ELF_STACK_RING3=1 -DHEPTAKERNEL_TEST_ELF_STACK_IRET_RFLAGS_BIT3=1 -DHEPTAKERNEL_TEST_RSP0_RING3=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/elf-stack-ring3-iret-rflags-bit3.elf: build/boot-elf-stack-ring3-iret-rflags-bit3.o $(ELF_STACK_RING3_SUPPORT) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(ELF_STACK_RING3_SUPPORT)
test-elf64-stack-ring3: test-x86-iret-user build/elf-stack-ring3-iret-stale-multiboot.elf build/elf-stack-ring3-iret-rflags-bit3-multiboot.elf


# Genuine HIA single-owner, one-invocation first-free claim over two disjoint,
# eight-page PMM-compatible zones. This is not SMP atomicity or general PMM.
.PHONY: test-pmm-dual-claim
build/pmm-dual-claim.o: src/pmm_dual_claim.hepta | build check-compiler
	@if test -d .toolchain/hepta; then $(PYTHON) -c 'import sys;sys.path.insert(0,".toolchain/hepta");from hepta.hia_agent_assembly import assemble_program;assemble_program(open("src/pmm_dual_claim.hepta","rb").read());print("HIA Core source preflight: PASS")'; fi
	@set -eu; tmp=$$(mktemp build/.pmm-dual.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	  env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	  nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/pmm-dual-claim.so: build/pmm-dual-claim.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/pmm-dual-claim-liar.o: tests/negative/pmm_dual_claim_allow_all.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/pmm-dual-claim-liar.so: build/pmm-dual-claim-liar.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-pmm-dual-claim: build/pmm-dual-claim.so build/pmm-dual-claim-liar.so
	@set -eu; a=$$(mktemp build/.dual-a.XXXXXX); b=$$(mktemp build/.dual-b.XXXXXX); trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  env -i PATH= "$(HEPTA_COMPILER)" < src/pmm_dual_claim.hepta > "$$a"; \
	  env -i PATH= "$(HEPTA_COMPILER)" < src/pmm_dual_claim.hepta > "$$b"; \
	  cmp "$$a" "$$b"; cmp "$$a" build/pmm-dual-claim.o
	timeout 90 $(PYTHON) tests/test_pmm_dual_claim.py build/pmm-dual-claim.so --object build/pmm-dual-claim.o
	$(PYTHON) tests/test_pmm_dual_claim.py build/pmm-dual-claim-liar.so --dishonest
test: test-pmm-dual-claim

# Physical QEMU test of the *unchanged* HIA object used by the native oracle.
# E820 admission and physical-memory readback stay explicit NON-HIA fixtures.
.PHONY: test-pmm-dual-qemu
build/pmm-dual-claim-boot.o: build/pmm-dual-claim.o
	objcopy --redefine-sym f0=dual_claim_f0 "$<" "$@"
build/pmm-dual-claim-liar-boot.o: build/pmm-dual-claim-liar.o
	objcopy --redefine-sym f0=dual_claim_f0 "$<" "$@"

DUAL_BOOT_SUPPORT := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o

build/boot-dual-hw.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-release.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-scrub.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_DUAL_SCRUB=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-scrub-bypass.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_DUAL_SCRUB=1 -DHEPTAKERNEL_TEST_PMM_DUAL_SCRUB_BYPASS=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-scrub-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_DUAL_SCRUB=1 -DHEPTAKERNEL_TEST_PMM_DUAL_SCRUB_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-stale.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_STALE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-liar.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_LIAR=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-decoy.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_DECOY=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"

build/dual-hw.elf build/dual-stale.elf build/dual-decoy.elf build/dual-release.elf: build/dual-%.elf: build/boot-dual-%.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o
build/dual-scrub.elf build/dual-scrub-bypass.elf build/dual-scrub-decoy.elf: build/dual-%.elf: build/boot-dual-%.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/page-zero-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/page-zero-boot.o
build/dual-liar.elf: build/boot-dual-liar.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-liar-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" "$<" $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-liar-boot.o
build/dual-%-multiboot.elf: build/dual-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-pmm-dual-qemu: test-pmm-dual-claim test-pmm-scrub-release test-pmm-scrub-claim build/dual-native-claim-multiboot.elf build/dual-native-claim-noop-multiboot.elf build/dual-native-scrub-multiboot.elf build/dual-native-scrub-noop-multiboot.elf build/dual-hw-multiboot.elf build/dual-stale-multiboot.elf build/dual-liar-multiboot.elf build/dual-decoy-multiboot.elf build/dual-release-multiboot.elf build/dual-scrub-multiboot.elf build/dual-scrub-bypass-multiboot.elf build/dual-scrub-decoy-multiboot.elf
	$(PYTHON) tests/test_pmm_dual_claim_qemu.py --qemu "$(QEMU)"

test-boot: test-pmm-dual-qemu
test: test-pmm-dual-qemu

# Single-invocation native HIA scrub-before-release; no SMP or DMA claim.
.PHONY: test-pmm-scrub-release
build/pmm-scrub-release.o: src/pmm_scrub_release.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.scrub-release.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	  env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	  nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/pmm-scrub-release.so: build/pmm-scrub-release.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/pmm-scrub-release-noop.o: tests/negative/pmm_scrub_release_noop.hepta Makefile | build check-compiler
	$(call HIA_PUBLISH_OBJECT,env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp")
build/pmm-scrub-release-noop.so: build/pmm-scrub-release-noop.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-pmm-scrub-release: build/pmm-scrub-release.so build/pmm-scrub-release-noop.so
	@set -eu; a=$$(mktemp build/.scrub-release-a.XXXXXX); b=$$(mktemp build/.scrub-release-b.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  env -i PATH= "$(HEPTA_COMPILER)" < src/pmm_scrub_release.hepta > "$$a"; \
	  env -i PATH= "$(HEPTA_COMPILER)" < src/pmm_scrub_release.hepta > "$$b"; \
	  cmp "$$a" "$$b"; cmp "$$a" build/pmm-scrub-release.o
	timeout 90 $(PYTHON) tests/test_pmm_scrub_release.py build/pmm-scrub-release.so --object build/pmm-scrub-release.o
	timeout 90 $(PYTHON) tests/test_pmm_scrub_release.py build/pmm-scrub-release-noop.so --negative

test: test-pmm-scrub-release

# The unchanged native HIA .text is symbol-renamed only for QEMU linking.
build/pmm-scrub-release-boot.o: build/pmm-scrub-release.o
	objcopy --redefine-sym f0=pmm_scrub_release_f0 "$<" "$@"
build/pmm-scrub-release-noop-boot.o: build/pmm-scrub-release-noop.o
	objcopy --redefine-sym f0=pmm_scrub_release_f0 "$<" "$@"
build/boot-dual-native-scrub.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_RELEASE=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-native-scrub-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_RELEASE_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/dual-native-scrub.elf: build/boot-dual-native-scrub.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-release-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-dual-native-scrub.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-release-boot.o
build/dual-native-scrub-noop.elf: build/boot-dual-native-scrub-noop.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-release-noop-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-dual-native-scrub-noop.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-release-noop-boot.o

# Genuine HIA Core v8 single-owner zero-before-claim for two eight-frame zones.
# This is not a replacement for privileged memory operations or SMP atomicity.
.PHONY: test-pmm-scrub-claim
build/pmm-scrub-claim.o: src/pmm_scrub_claim.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.scrub-claim.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	  env -i PATH='' "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	  nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/pmm-scrub-claim.so: build/pmm-scrub-claim.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/pmm-scrub-claim-noop.o: tests/negative/pmm_scrub_claim_noop.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.scrub-claim-noop.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	  env -i PATH='' "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	  nm_undefined=$$(nm -u "$$tmp") && test -z "$$nm_undefined" || exit 1; mv "$$tmp" "$@"
build/pmm-scrub-claim-noop.so: build/pmm-scrub-claim-noop.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
test-pmm-scrub-claim: build/pmm-scrub-claim.so build/pmm-scrub-claim-noop.so
	@set -eu; a=$$(mktemp build/.claim-a.XXXXXX); b=$$(mktemp build/.claim-b.XXXXXX); \
	  trap 'rm -f "$$a" "$$b"' EXIT HUP INT TERM; \
	  env -i PATH='' "$(HEPTA_COMPILER)" < src/pmm_scrub_claim.hepta > "$$a"; \
	  env -i PATH='' "$(HEPTA_COMPILER)" < src/pmm_scrub_claim.hepta > "$$b"; \
	  cmp "$$a" "$$b"; cmp "$$a" build/pmm-scrub-claim.o
	timeout 90 $(PYTHON) tests/test_pmm_scrub_claim.py build/pmm-scrub-claim.so --object build/pmm-scrub-claim.o
	timeout 90 $(PYTHON) tests/test_pmm_scrub_claim.py build/pmm-scrub-claim-noop.so --negative

test: test-pmm-scrub-claim

# QEMU admission for the exact native HIA zero-before-claim object from the
# independently tested host ABI; the GNU assembly remains a test-only bridge.
build/pmm-scrub-claim-boot.o: build/pmm-scrub-claim.o
	objcopy --redefine-sym f0=pmm_scrub_claim_f0 "$<" "$@"
build/pmm-scrub-claim-noop-boot.o: build/pmm-scrub-claim-noop.o
	objcopy --redefine-sym f0=pmm_scrub_claim_f0 "$<" "$@"
build/boot-dual-native-claim.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_CLAIM=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/boot-dual-native-claim-noop.o: arch/x86_64/boot.S build/boot-cases.bin
	cc -DHEPTAKERNEL_TEST_PMM_DUAL_HW=1 -DHEPTAKERNEL_TEST_PMM_DUAL_RELEASE=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_CLAIM=1 -DHEPTAKERNEL_TEST_PMM_NATIVE_SCRUB_CLAIM_NOOP=1 -c -m64 -nostdlib -fno-pie -o "$@" "$<"
build/dual-native-claim.elf: build/boot-dual-native-claim.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-claim-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-dual-native-claim.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-claim-boot.o
build/dual-native-claim-noop.elf: build/boot-dual-native-claim-noop.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-claim-noop-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "$@" build/boot-dual-native-claim-noop.o $(DUAL_BOOT_SUPPORT) build/pmm-dual-claim-boot.o build/pmm-scrub-claim-noop-boot.o

# Supplemental HIA-native cross-CPU snapshot gate; part of full make test.
include tools/x86_shootdown.mk
include tools/x86_shootdown_full_cohort.mk

# Conservative pinned Kbuild activation contributes an independent fixture,
# never credit toward Linux driver, ABI or whole-system acceptance.
.PHONY: test-linux-kbuild-object-activation
test-linux-kbuild-object-activation:
	$(PYTHON) tests/test_linux_kbuild_object_activation.py
	$(PYTHON) tests/test_linux_kbuild_elseif.py
	$(PYTHON) tests/test_linux_kbuild_ifdef.py

test: test-linux-kbuild-object-activation

# Isolated single-vCPU PIT IRQ0 guest fixture. Generic boot remains unchanged.
PIT_IRQ_COMMON := build/kernel.o build/e820-boot.o build/arena-boot.o build/owner-boot.o build/reservation-boot.o build/pte-boot.o build/pt-commit-boot.o build/pf-gate-boot.o build/idt-gate-boot.o build/user-gdt-boot.o build/tss-gdt-boot.o build/tss-state-boot.o
PIT_IRQ_FLAGS_no-eoi := -DHEPTAKERNEL_TEST_PIT_DROP_EOI=1
PIT_IRQ_FLAGS_no-wake := -DHEPTAKERNEL_TEST_PIT_DROP_WAKE=1
PIT_IRQ_CASES := ok no-eoi no-wake

build/guest-pit-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_irq.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_PIT_IRQ=1 $(PIT_IRQ_FLAGS_$*) -o "$@" "$<"

build/guest-pit-%-multiboot.elf: build/guest-pit-%-boot.o $(PIT_IRQ_COMMON) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-$*.elf" "$<" $(PIT_IRQ_COMMON)
	test -z "$$(nm -u "build/guest-pit-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-$*.elf" "$@"

.PHONY: test-guest-pit-irq
test-guest-pit-irq: $(PIT_IRQ_CASES:%=build/guest-pit-%-multiboot.elf)
	sha256sum $^ > build/guest-pit-image-sha256.txt
	cat build/guest-pit-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_irq.py "$(QEMU)"

# Guarded IRQ0-to-task fixture; keep the earlier PIT probes independently built.
PIT_DISPATCH_FLAGS_no-handoff := -DHEPTAKERNEL_TEST_PIT_SUPPRESS_DISPATCH=1
PIT_DISPATCH_FLAGS_wrong-stack := -DHEPTAKERNEL_TEST_PIT_SUPPRESS_STACK=1
PIT_DISPATCH_CASES := ok wrong-order no-handoff wrong-stack

build/guest-pit-dispatch-wrong-order.hepta: src/guest_pit_dispatch.hepta | build
	@set -eu; test "$$(grep -Fc 'bool.and(a_pending,a_ready)' "$<")" -eq 1; \
	sed 's/bool.and(a_pending,a_ready)/bool.and(a_pending,a_pending)/' "$<" > "$@"

build/guest-pit-dispatch-ok-src.o: src/guest_pit_dispatch.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pit-dispatch.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	objcopy --redefine-sym f0=guest_pit_dispatch_f0 "$$tmp" "$@"

build/guest-pit-dispatch-wrong-order-src.o: build/guest-pit-dispatch-wrong-order.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pit-dispatch.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	objcopy --redefine-sym f0=guest_pit_dispatch_f0 "$$tmp" "$@"

build/guest-pit-task-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_irq.inc arch/x86_64/guest_pit_dispatch.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_PIT_IRQ=1 -DHEPTAKERNEL_TEST_PIT_DISPATCH=1 $(PIT_DISPATCH_FLAGS_$*) -o "$@" "$<"

build/guest-pit-task-wrong-order-multiboot.elf: build/guest-pit-task-wrong-order-boot.o build/guest-pit-dispatch-wrong-order-src.o $(PIT_IRQ_COMMON) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-task-wrong-order.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-task-wrong-order.elf")"
	objcopy -O elf32-i386 "build/guest-pit-task-wrong-order.elf" "$@"

build/guest-pit-task-%-multiboot.elf: build/guest-pit-task-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_IRQ_COMMON) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-task-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-task-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-task-$*.elf" "$@"

.PHONY: test-guest-pit-dispatch
test-guest-pit-dispatch: $(PIT_DISPATCH_CASES:%=build/guest-pit-task-%-multiboot.elf)
	sha256sum $^ build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o > build/guest-pit-task-image-sha256.txt
	cat build/guest-pit-task-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_dispatch.py "$(QEMU)"

# A live queue with no due deadline and a completely drained queue both idle.
PIT_IDLE_QUEUE_CASES := ok early drop-idle
PIT_IDLE_QUEUE_FLAGS_drop-idle := -DHEPTAKERNEL_TEST_PIT_DROP_IDLE_ACCOUNT=1
PIT_IDLE_QUEUE_SELECTOR_early := build/guest-pit-dispatch-early-src.o

build/guest-pit-dispatch-early.hepta: src/guest_pit_dispatch.hepta | build
	@set -eu; test "$$(grep -Fc 'a_ready:bool = compare.le(a_due,tick)' "$<")" -eq 1; \
	sed 's/a_ready:bool = compare.le(a_due,tick)/early_due:u8 = const() {"value":2}\n  a_ready:bool = compare.le(early_due,tick)/' "$<" > "$@"

build/guest-pit-dispatch-early-src.o: build/guest-pit-dispatch-early.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.pit-dispatch.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	objcopy --redefine-sym f0=guest_pit_dispatch_f0 "$$tmp" "$@"

build/guest-pit-idle-queue-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_irq.inc arch/x86_64/guest_pit_dispatch.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_PIT_IRQ=1 -DHEPTAKERNEL_TEST_PIT_DISPATCH=1 -DHEPTAKERNEL_TEST_PIT_IDLE_QUEUE=1 $(PIT_IDLE_QUEUE_FLAGS_$*) -o "$@" "$<"

.SECONDEXPANSION:
build/guest-pit-idle-queue-%-multiboot.elf: build/guest-pit-idle-queue-%-boot.o $$(or $$(PIT_IDLE_QUEUE_SELECTOR_$$*),build/guest-pit-dispatch-ok-src.o) $(PIT_IRQ_COMMON) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-idle-queue-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-idle-queue-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-idle-queue-$*.elf" "$@"

.PHONY: test-guest-pit-idle-queue
test-guest-pit-idle-queue: $(PIT_IDLE_QUEUE_CASES:%=build/guest-pit-idle-queue-%-multiboot.elf)
	sha256sum $^ build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-early-src.o > build/guest-pit-idle-queue-image-sha256.txt
	cat build/guest-pit-idle-queue-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_idle_queue.py "$(QEMU)"

# Real CPL3 A -> B -> A timer switch on one CPU with native HIA selection.
PIT_CPL3_CASES := ok wrong-order lost-gpr restart-a bad-frame
PIT_CPL3_FLAGS_restart-a := -DHEPTAKERNEL_TEST_PC3_RESTART_A=1
PIT_CPL3_FLAGS_lost-gpr := -DHEPTAKERNEL_TEST_PC3_LOST_GPR=1
PIT_CPL3_FLAGS_bad-frame := -DHEPTAKERNEL_TEST_PC3_BAD_FRAME=1
PIT_CPL3_SELECTOR_wrong-order := build/guest-pit-dispatch-wrong-order-src.o
PIT_CPL3_COMMON := $(PIT_IRQ_COMMON) build/pde-2m-boot.o build/upper-user-boot.o build/x86-iret-user-admit.o

build/guest-pit-cpl3-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 $(PIT_CPL3_FLAGS_$*) -o "$@" "$<"

build/guest-pit-cpl3-%-multiboot.elf: build/guest-pit-cpl3-%-boot.o $$(or $$(PIT_CPL3_SELECTOR_$$*),build/guest-pit-dispatch-ok-src.o) $(PIT_CPL3_COMMON) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-cpl3-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-cpl3-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-cpl3-$*.elf" "$@"

.PHONY: test-guest-pit-cpl3
test-guest-pit-cpl3: $(PIT_CPL3_CASES:%=build/guest-pit-cpl3-%-multiboot.elf)
	sha256sum $^ build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/x86-iret-user-admit.o > build/guest-pit-cpl3-image-sha256.txt
	cat build/guest-pit-cpl3-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cpl3.py "$(QEMU)"

PIT_CR3_CASES := ok skip-root shared-leaf bad-root
PIT_CR3_FLAGS_skip-root := -DHEPTAKERNEL_TEST_PC3_SKIP_ROOT=1
PIT_CR3_FLAGS_shared-leaf := -DHEPTAKERNEL_TEST_PC3_SHARED_LEAF=1
PIT_CR3_FLAGS_bad-root := -DHEPTAKERNEL_TEST_PC3_BAD_ROOT=1

build/guest-pit-cr3-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 $(PIT_CR3_FLAGS_$*) -o "$@" "$<"

build/guest-pit-cr3-%-multiboot.elf: build/guest-pit-cr3-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-cr3-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-cr3-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-cr3-$*.elf" "$@"

.PHONY: test-guest-pit-cr3
test-guest-pit-cr3: $(PIT_CR3_CASES:%=build/guest-pit-cr3-%-multiboot.elf)
	sha256sum $^ build/guest-pit-dispatch-ok-src.o build/cr3-boot.o build/pde-2m-boot.o > build/guest-pit-cr3-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)"

PIT_CR3_RX_CASES := ok shared-rx same-rx-bytes
PIT_CR3_RX_FLAGS_shared-rx := -DHEPTAKERNEL_TEST_PC3_SHARED_RX=1
PIT_CR3_RX_FLAGS_same-rx-bytes := -DHEPTAKERNEL_TEST_PC3_SAME_RX_BYTES=1

build/guest-pit-rx-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_RX=1 $(PIT_CR3_RX_FLAGS_$*) -o "$@" "$<"

build/guest-pit-rx-%-multiboot.elf: build/guest-pit-rx-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-rx-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-rx-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-rx-$*.elf" "$@"

.PHONY: test-guest-pit-cr3-rx
test-guest-pit-cr3-rx: $(PIT_CR3_RX_CASES:%=build/guest-pit-rx-%-multiboot.elf)
	sha256sum $^ build/guest-pit-dispatch-ok-src.o build/cr3-boot.o build/pde-2m-boot.o > build/guest-pit-rx-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" rx

# Opt-in real user/scheduler test with two descriptor tables and cursors.
PIT_FD_CASES := ok shared-table shared-backing
PIT_FD_FLAGS_shared-table := -DHEPTAKERNEL_TEST_PC3_SHARED_FD_TABLE=1
PIT_FD_FLAGS_shared-backing := -DHEPTAKERNEL_TEST_PC3_SHARED_FD_BACKING=1

build/guest-pit-fd-route.o: src/vfs_fd_route.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.native"
	objcopy --redefine-sym f0=pit_fd_route_f0 "$@.native" "$@"

build/guest-pit-fd-read.o: src/vfs_ram_file.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.native"
	objcopy --redefine-sym f0=pit_fd_read_f0 "$@.native" "$@"

build/guest-pit-fd-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-%-multiboot.elf: build/guest-pit-fd-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-$*.elf" "$@"

.PHONY: test-guest-pit-cr3-fd
test-guest-pit-cr3-fd: $(PIT_FD_CASES:%=build/guest-pit-fd-%-multiboot.elf)
	sha256sum $^ build/guest-pit-fd-route.o build/guest-pit-fd-read.o > build/guest-pit-fd-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd

# This opt-in variant uses hardware SYSCALL, bounded native frame admission,
# and a supervisor-synthesized IRET frame. The earlier UD2 fixture is unchanged.
PIT_FD_SYSCALL_CASES := ok shared-table shared-backing

build/guest-pit-fd-syscall-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-syscall-%-multiboot.elf: build/guest-pit-fd-syscall-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-syscall-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-syscall-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-syscall-$*.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-syscall
test-guest-pit-cr3-fd-syscall: $(PIT_FD_SYSCALL_CASES:%=build/guest-pit-fd-syscall-%-multiboot.elf)
	sha256sum $^ build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o > build/guest-pit-fd-syscall-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-syscall

build/guest-pit-fd-read-abi-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-read-abi-%-multiboot.elf: build/guest-pit-fd-read-abi-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-read-abi-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-read-abi-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-read-abi-$*.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-read-abi
test-guest-pit-cr3-fd-read-abi: $(PIT_FD_SYSCALL_CASES:%=build/guest-pit-fd-read-abi-%-multiboot.elf)
	sha256sum $^ build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o > build/guest-pit-fd-read-abi-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-read-abi

# Separate native argument admission for the fixed read fixture.
build/guest-pit-fd-admit.raw.o: src/x86_guest_read_admit.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-admit.o: build/guest-pit-fd-admit.raw.o
	objcopy --redefine-sym guest_read_admit=pit_fd_read_admit_f0 "$<" "$@"

build/guest-pit-fd-admit.so: build/guest-pit-fd-admit.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-native-admit-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-native-admit-%-multiboot.elf: build/guest-pit-fd-native-admit-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-native-admit-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-native-admit-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-native-admit-$*.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-native-admit
test-guest-pit-cr3-fd-native-admit: $(PIT_FD_SYSCALL_CASES:%=build/guest-pit-fd-native-admit-%-multiboot.elf) build/guest-pit-fd-native-admit-badlen-mutant-multiboot.elf build/guest-pit-fd-admit.so
	sha256sum $^ build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-admit-mutant.o > build/guest-pit-fd-native-admit-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_admit.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-native-admit

build/guest-pit-fd-admit-mutant.hepta: src/x86_guest_read_admit.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("18446744073709551594")==1; Path("$@").write_text(s.replace("18446744073709551594","0"))'

build/guest-pit-fd-admit-mutant.o: build/guest-pit-fd-admit-mutant.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.raw"
	test -s "$@.raw" && test -z "$$(nm -u "$@.raw")"
	objcopy --redefine-sym guest_read_admit=pit_fd_read_admit_f0 "$@.raw" "$@"

build/guest-pit-fd-native-admit-badlen-mutant-multiboot.elf: build/guest-pit-fd-native-admit-ok-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-native-admit-badlen-mutant.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-native-admit-badlen-mutant.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-native-admit-badlen-mutant.elf" "$@"

# Opt-in native one-byte copy following the fixed read admission.
build/guest-pit-fd-copy.raw.o: src/x86_guest_read_copy.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-copy.o: build/guest-pit-fd-copy.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-copy.so: build/guest-pit-fd-copy.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-copy-mutant.hepta: src/x86_guest_read_copy.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("buffer.load(reply2,byte_offset)")==1; Path("$@").write_text(s.replace("buffer.load(reply2,byte_offset)","const() {\"value\":0}"))'

build/guest-pit-fd-copy-mutant.raw.o: build/guest-pit-fd-copy-mutant.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-copy-mutant.o: build/guest-pit-fd-copy-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-copy-mutant.so: build/guest-pit-fd-copy-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-native-copy-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-native-copy-%-multiboot.elf: build/guest-pit-fd-native-copy-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-copy.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-native-copy-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-native-copy-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-native-copy-$*.elf" "$@"

build/guest-pit-fd-native-copy-copy-mutant-multiboot.elf: build/guest-pit-fd-native-copy-ok-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-copy-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-native-copy-copy-mutant.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-native-copy-copy-mutant.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-native-copy-copy-mutant.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-native-copy
test-guest-pit-cr3-fd-native-copy: $(PIT_FD_SYSCALL_CASES:%=build/guest-pit-fd-native-copy-%-multiboot.elf) build/guest-pit-fd-native-copy-copy-mutant-multiboot.elf build/guest-pit-fd-copy.so build/guest-pit-fd-copy-mutant.so
	sha256sum $^ build/guest-pit-fd-copy.o build/guest-pit-fd-copy-mutant.o > build/guest-pit-fd-native-copy-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_copy.py
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-native-copy

# Opt-in checked reply header before native publication.
PIT_FD_FLAGS_bad-count := -DHEPTAKERNEL_TEST_PC3_BAD_READ_COUNT=1
PIT_FD_FLAGS_bad-status := -DHEPTAKERNEL_TEST_PC3_BAD_READ_STATUS=1
PIT_FD_CHECKED_CASES := $(PIT_FD_SYSCALL_CASES) bad-count bad-status
build/guest-pit-fd-checked-copy.raw.o: src/x86_guest_read_checked_copy.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-checked-copy.o: build/guest-pit-fd-checked-copy.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-checked-copy.so: build/guest-pit-fd-checked-copy.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-checked-copy-mutant.hepta: src/x86_guest_read_checked_copy.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("compare.eq(hb_actual,hb_expected)")==1; Path("$@").write_text(s.replace("compare.eq(hb_actual,hb_expected)","compare.eq(hb_expected,hb_expected)"))'

build/guest-pit-fd-checked-copy-mutant.raw.o: build/guest-pit-fd-checked-copy-mutant.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-checked-copy-mutant.o: build/guest-pit-fd-checked-copy-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-checked-copy-mutant.so: build/guest-pit-fd-checked-copy-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-checked-copy-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_CHECKED_COPY=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-checked-copy-%-multiboot.elf: build/guest-pit-fd-checked-copy-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-checked-copy.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-checked-copy-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-checked-copy-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-checked-copy-$*.elf" "$@"

build/guest-pit-fd-checked-copy-header-bypass-multiboot.elf: build/guest-pit-fd-checked-copy-bad-count-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-checked-copy-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-checked-copy-header-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-checked-copy-header-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-checked-copy-header-bypass.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-checked-copy
test-guest-pit-cr3-fd-checked-copy: $(PIT_FD_CHECKED_CASES:%=build/guest-pit-fd-checked-copy-%-multiboot.elf) build/guest-pit-fd-checked-copy-header-bypass-multiboot.elf build/guest-pit-fd-checked-copy.so build/guest-pit-fd-checked-copy-mutant.so
	sha256sum $^ build/guest-pit-fd-checked-copy.o build/guest-pit-fd-checked-copy-mutant.o > build/guest-pit-fd-checked-copy-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_checked_copy.py
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-checked-copy

# Opt-in pre/post read transition validation before native publication.
PIT_FD_FLAGS_bad-position := -DHEPTAKERNEL_TEST_PC3_BAD_READ_POSITION=1
PIT_FD_FLAGS_bad-generation := -DHEPTAKERNEL_TEST_PC3_BAD_READ_GENERATION=1
PIT_FD_FLAGS_bad-live-size := -DHEPTAKERNEL_TEST_PC3_BAD_LIVE_SIZE=1
PIT_FD_FLAGS_bad-live-cursor := -DHEPTAKERNEL_TEST_PC3_BAD_LIVE_CURSOR=1
PIT_FD_FLAGS_bad-payload := -DHEPTAKERNEL_TEST_PC3_BAD_READ_PAYLOAD=1
PIT_FD_TRANSITION_CASES := $(PIT_FD_SYSCALL_CASES) bad-position bad-generation bad-live-size bad-live-cursor bad-payload
build/guest-pit-fd-transition-copy.raw.o: src/x86_guest_read_transition_copy.hepta | build check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-transition-copy.o: build/guest-pit-fd-transition-copy.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-transition-copy.so: build/guest-pit-fd-transition-copy.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-transition-copy-mutant.hepta: src/x86_guest_read_transition_copy.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("bool.and(metadata_ok,transition_ok)")==1; Path("$@").write_text(s.replace("bool.and(metadata_ok,transition_ok)","compare.eq(old_pos,old_pos)"))'

build/guest-pit-fd-transition-copy-mutant.raw.o: build/guest-pit-fd-transition-copy-mutant.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-transition-copy-mutant.o: build/guest-pit-fd-transition-copy-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-transition-copy-mutant.so: build/guest-pit-fd-transition-copy-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-transition-copy-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_CHECKED_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-transition-copy-%-multiboot.elf: build/guest-pit-fd-transition-copy-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-transition-copy-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-transition-copy-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-transition-copy-$*.elf" "$@"

build/guest-pit-fd-transition-copy-transition-bypass-multiboot.elf: build/guest-pit-fd-transition-copy-bad-position-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-transition-copy-transition-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-transition-copy-transition-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-transition-copy-transition-bypass.elf" "$@"

build/guest-pit-fd-transition-copy-payload-mutant.hepta: src/x86_guest_read_transition_copy.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("compare.eq(actual_payload,expected_payload)")==1; Path("$@").write_text(s.replace("compare.eq(actual_payload,expected_payload)","compare.eq(actual_payload,actual_payload)"))'

build/guest-pit-fd-transition-copy-payload-mutant.raw.o: build/guest-pit-fd-transition-copy-payload-mutant.hepta | check-compiler
	"$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-transition-copy-payload-mutant.o: build/guest-pit-fd-transition-copy-payload-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_read_copy_f0 "$<" "$@"

build/guest-pit-fd-transition-copy-payload-mutant.so: build/guest-pit-fd-transition-copy-payload-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-transition-copy-payload-bypass-multiboot.elf: build/guest-pit-fd-transition-copy-bad-payload-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-payload-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-transition-copy-payload-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-transition-copy-payload-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-transition-copy-payload-bypass.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-transition-copy
test-guest-pit-cr3-fd-transition-copy: $(PIT_FD_TRANSITION_CASES:%=build/guest-pit-fd-transition-copy-%-multiboot.elf) build/guest-pit-fd-transition-copy-transition-bypass-multiboot.elf build/guest-pit-fd-transition-copy.so build/guest-pit-fd-transition-copy-mutant.so build/guest-pit-fd-transition-copy-payload-bypass-multiboot.elf build/guest-pit-fd-transition-copy-payload-mutant.so
	sha256sum $^ build/guest-pit-fd-transition-copy.o build/guest-pit-fd-transition-copy-mutant.o build/guest-pit-fd-transition-copy-payload-mutant.o > build/guest-pit-fd-transition-copy-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_transition_copy.py
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-transition-copy

# Separate native pre-read snapshot experiment; inherited targets unchanged.
PIT_FD_FLAGS_bad-pre-size := -DHEPTAKERNEL_TEST_PC3_BAD_PRE_SIZE=1
PIT_FD_SNAPSHOT_CASES := $(PIT_FD_TRANSITION_CASES) bad-pre-size
build/guest-pit-fd-snapshot.raw.o: src/x86_guest_read_snapshot.hepta | build check-compiler
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-snapshot-mutant.hepta: src/x86_guest_read_snapshot.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("compare.le(size,cap)")==1; Path("$@").write_text(s.replace("compare.le(size,cap)","compare.eq(size,size)"))'

build/guest-pit-fd-snapshot-mutant.raw.o: build/guest-pit-fd-snapshot-mutant.hepta | check-compiler
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"

build/guest-pit-fd-snapshot.o: build/guest-pit-fd-snapshot.raw.o
	objcopy --redefine-sym f0=pit_fd_read_snapshot_f0 "$<" "$@"

build/guest-pit-fd-snapshot.so: build/guest-pit-fd-snapshot.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-snapshot-mutant.o: build/guest-pit-fd-snapshot-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_read_snapshot_f0 "$<" "$@"

build/guest-pit-fd-snapshot-mutant.so: build/guest-pit-fd-snapshot-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")

build/guest-pit-fd-snapshot-copy-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_CHECKED_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_SNAPSHOT=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-snapshot-copy-%-multiboot.elf: build/guest-pit-fd-snapshot-copy-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o build/guest-pit-fd-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-snapshot-copy-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-snapshot-copy-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-snapshot-copy-$*.elf" "$@"

build/guest-pit-fd-snapshot-copy-transition-bypass-multiboot.elf: build/guest-pit-fd-snapshot-copy-bad-position-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-mutant.o build/guest-pit-fd-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-snapshot-copy-transition-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-snapshot-copy-transition-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-snapshot-copy-transition-bypass.elf" "$@"

build/guest-pit-fd-snapshot-copy-payload-bypass-multiboot.elf: build/guest-pit-fd-snapshot-copy-bad-payload-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-payload-mutant.o build/guest-pit-fd-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-snapshot-copy-payload-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-snapshot-copy-payload-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-snapshot-copy-payload-bypass.elf" "$@"

build/guest-pit-fd-snapshot-copy-snapshot-bypass-multiboot.elf: build/guest-pit-fd-snapshot-copy-bad-pre-size-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o build/guest-pit-fd-snapshot-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-snapshot-copy-snapshot-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-snapshot-copy-snapshot-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-snapshot-copy-snapshot-bypass.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-snapshot-copy
test-guest-pit-cr3-fd-snapshot-copy: $(PIT_FD_SNAPSHOT_CASES:%=build/guest-pit-fd-snapshot-copy-%-multiboot.elf) build/guest-pit-fd-snapshot-copy-transition-bypass-multiboot.elf build/guest-pit-fd-snapshot-copy-payload-bypass-multiboot.elf build/guest-pit-fd-snapshot-copy-snapshot-bypass-multiboot.elf build/guest-pit-fd-snapshot.so build/guest-pit-fd-snapshot-mutant.so
	sha256sum $^ build/guest-pit-fd-snapshot.o build/guest-pit-fd-snapshot-mutant.o > build/guest-pit-fd-snapshot-copy-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_snapshot.py
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-snapshot-copy

# Independent native post-state capture (raw state, not a validity claim).
build/guest-pit-fd-post-snapshot.raw.o: src/x86_guest_read_post_snapshot.hepta | build check-compiler
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"
build/guest-pit-fd-post-snapshot.o: build/guest-pit-fd-post-snapshot.raw.o
	objcopy --redefine-sym f0=pit_fd_post_snapshot_f0 "$<" "$@"
build/guest-pit-fd-post-snapshot.so: build/guest-pit-fd-post-snapshot.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/guest-pit-fd-post-snapshot-mutant.hepta: src/x86_guest_read_post_snapshot.hepta | build
	$(PYTHON) -c 'from pathlib import Path; s=Path("$<").read_text(); assert s.count("call(si,p,pos)")==1; Path("$@").write_text(s.replace("call(si,p,pos)","call(si,p,size)"))'
build/guest-pit-fd-post-snapshot-mutant.raw.o: build/guest-pit-fd-post-snapshot-mutant.hepta | check-compiler
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$@.tmp"
	test -s "$@.tmp" && test -z "$$(nm -u "$@.tmp")"
	mv "$@.tmp" "$@"
build/guest-pit-fd-post-snapshot-mutant.so: build/guest-pit-fd-post-snapshot-mutant.raw.o Makefile
	$(call HIA_PUBLISH_OBJECT,ld -shared -z noexecstack -o "$$tmp" "$<")
build/guest-pit-fd-post-snapshot-copy-%-boot.o: arch/x86_64/boot.S arch/x86_64/guest_pit_cpl3.inc arch/x86_64/guest_pit_fd.inc build/boot-cases.bin
	cc -c -m64 -nostdlib -fno-pie -DHEPTAKERNEL_TEST_RSP0_RING3=1 -DHEPTAKERNEL_TEST_PIT_CPL3=1 -DHEPTAKERNEL_TEST_PIT_CR3=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_SYSCALL=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_READ_ABI=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_ADMIT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_CHECKED_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_TRANSITION_COPY=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_NATIVE_SNAPSHOT=1 -DHEPTAKERNEL_TEST_PIT_CR3_FD_POST_SNAPSHOT=1 $(PIT_FD_FLAGS_$*) -o "$@" "$<"

build/guest-pit-fd-post-snapshot-copy-%-multiboot.elf: build/guest-pit-fd-post-snapshot-copy-%-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o build/guest-pit-fd-snapshot.o build/guest-pit-fd-post-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-post-snapshot-copy-$*.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-post-snapshot-copy-$*.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-post-snapshot-copy-$*.elf" "$@"

build/guest-pit-fd-post-snapshot-copy-transition-bypass-multiboot.elf: build/guest-pit-fd-post-snapshot-copy-bad-position-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-mutant.o build/guest-pit-fd-snapshot.o build/guest-pit-fd-post-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-post-snapshot-copy-transition-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-post-snapshot-copy-transition-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-post-snapshot-copy-transition-bypass.elf" "$@"

build/guest-pit-fd-post-snapshot-copy-payload-bypass-multiboot.elf: build/guest-pit-fd-post-snapshot-copy-bad-payload-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy-payload-mutant.o build/guest-pit-fd-snapshot.o build/guest-pit-fd-post-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-post-snapshot-copy-payload-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-post-snapshot-copy-payload-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-post-snapshot-copy-payload-bypass.elf" "$@"

build/guest-pit-fd-post-snapshot-copy-snapshot-bypass-multiboot.elf: build/guest-pit-fd-post-snapshot-copy-bad-pre-size-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o build/guest-pit-fd-snapshot-mutant.o build/guest-pit-fd-post-snapshot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-post-snapshot-copy-snapshot-bypass.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-post-snapshot-copy-snapshot-bypass.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-post-snapshot-copy-snapshot-bypass.elf" "$@"

.PHONY: test-guest-pit-cr3-fd-post-snapshot-copy
test-guest-pit-cr3-fd-post-snapshot-copy: $(PIT_FD_SNAPSHOT_CASES:%=build/guest-pit-fd-post-snapshot-copy-%-multiboot.elf) build/guest-pit-fd-post-snapshot-copy-transition-bypass-multiboot.elf build/guest-pit-fd-post-snapshot-copy-payload-bypass-multiboot.elf build/guest-pit-fd-post-snapshot-copy-snapshot-bypass-multiboot.elf build/guest-pit-fd-snapshot.so build/guest-pit-fd-snapshot-mutant.so build/guest-pit-fd-post-snapshot.so build/guest-pit-fd-post-snapshot-mutant.so build/guest-pit-fd-post-snapshot-copy-post-check-multiboot.elf build/guest-pit-fd-post-snapshot-copy-post-mutant-multiboot.elf
	sha256sum $^ build/guest-pit-fd-snapshot.o build/guest-pit-fd-snapshot-mutant.o build/guest-pit-fd-post-snapshot.o build/guest-pit-fd-post-snapshot-mutant.o > build/guest-pit-fd-post-snapshot-copy-image-sha256.txt
	$(PYTHON) -I -S -B tests/test_x86_guest_read_post_snapshot.py
	$(PYTHON) -I -S -B tests/test_guest_pit_cr3.py "$(QEMU)" fd-post-snapshot-copy

PIT_FD_FLAGS_post-check := -DHEPTAKERNEL_TEST_PC3_POST_CAPTURE_CHECK=1
build/guest-pit-fd-post-snapshot-mutant.o: build/guest-pit-fd-post-snapshot-mutant.raw.o
	objcopy --redefine-sym f0=pit_fd_post_snapshot_f0 "$<" "$@"
build/guest-pit-fd-post-snapshot-copy-post-mutant-multiboot.elf: build/guest-pit-fd-post-snapshot-copy-post-check-boot.o build/guest-pit-dispatch-ok-src.o $(PIT_CPL3_COMMON) build/cr3-boot.o build/guest-pit-fd-route.o build/guest-pit-fd-read.o build/syscall-return-frame-boot.o build/guest-pit-fd-admit.o build/guest-pit-fd-transition-copy.o build/guest-pit-fd-snapshot.o build/guest-pit-fd-post-snapshot-mutant.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -o "build/guest-pit-fd-post-snapshot-copy-post-mutant.elf" $(filter %.o,$^)
	test -z "$$(nm -u "build/guest-pit-fd-post-snapshot-copy-post-mutant.elf")"
	objcopy -O elf32-i386 "build/guest-pit-fd-post-snapshot-copy-post-mutant.elf" "$@"

include tools/privileged_io.mk
include tools/user_frame.mk
include tools/net_e1000.mk
include tools/net_e1000_irq.mk
include tools/net_native_pci.mk
include tools/net_ipv6.mk
include tools/net_arp.mk
include tools/net_udp.mk
include tools/net_udp6.mk
include tools/net_udp6_atomic.mk
include tools/net_tcp6.mk
include tools/net_tcp6_endpoint.mk
include tools/net_tcp6_irq.mk
include tools/net_endpoint.mk
include tools/net_ndp.mk

# A failed external object inspection cannot publish a native build artifact.
.PHONY: test-foundation-image-publication
test-foundation-image-publication:
	$(PYTHON) -I -S -B tests/test_foundation_image_publication.py --report build/foundation-image-publication-report.json --work-root build/foundation-image-publication-fixtures

.PHONY: test-build-publication
test-build-publication: check-compiler | build
	$(PYTHON) -I -S -B tests/test_build_publication.py "$(HEPTA_COMPILER)"
test: test-build-publication

# Variable-size physical arenas coordinated by one native HIA operation.
include tools/pmm_multi_arena.mk
include tools/pmm_contiguous.mk
include tools/pmm_multi_init.mk
include tools/multiboot_mmap.mk
include tools/vfs_guest_io.mk

include tools/vfs_guest_open.mk
include tools/vfs_guest_open_pio.mk
include tools/vfs_guest_open_seek.mk
include tools/vfs_guest_open_truncate.mk
include tools/vfs_guest_open_replace.mk

include tools/guest_anon.mk

include tools/vfs_guest_open_otrunc.mk
include tools/vfs_guest_file_exec.mk
include tools/vfs_native_return.mk
include tools/vfs_guest_file_reexec.mk
include tools/vfs_native_exec_return.mk
include tools/vfs_native_reexec_return.mk
include tools/kernel_rf.mk
include tools/kernel_rf_pit.mk
include tools/vfs_exec_vectors.mk

include tools/linux_reference.mk

include tools/native_syscall_capture.mk

include tools/vfs_iovec.mk

include tools/net_pit_clock.mk

include tools/net_tcp6_linux_peer.mk

include tools/vfs_native_syscall_capture.mk

include tools/net_tcp6_retransmit.mk

include tools/net_irq_coalesced.mk
include tools/net_irq_coalesced_burst.mk

include tools/vfs_native_scalar_syscalls.mk

include tools/net_tcp6_retransmit_device.mk

include tools/net_tcp6_retransmit_linux.mk
include tools/vfs_native_lifecycle_syscalls.mk
include tools/vfs_native_fcntl_syscalls.mk
include tools/vfs_native_dupfd_syscalls.mk
include tools/native_raw_file_exec.mk
include tools/pf_user.mk
include tools/pf_rsvd_runtime.mk
include tools/vfs_native_io_syscalls.mk
include tools/vfs_native_open_syscalls.mk
include tools/hia_link_scalar.mk
include tools/hia_link_views.mk
include tools/hia_view_prelink24.mk
include tools/hia_view_prelink32.mk
include tools/vfs_close_range.mk
include tools/vfs_close_range_guest.mk
include tools/vfs_reexec_close_range_v1.mk
include tools/vfs_legacy_open.mk
include tools/anon_paging_mode.mk
include tools/vfs_exec_paging_mode.mk
include tools/vfs_native_exec_io_syscalls.mk
include tools/vfs_native_exec_pio_syscalls.mk
include tools/vfs_native_truncate_syscalls.mk
include tools/vfs_linked_io.mk
include tools/vfs_native_open_packet.mk
include tools/linux_syscall_request.mk
include tools/hia_object_snapshot.mk
include tools/linux_vfs_io.mk
include tools/linux_vfs_entry.mk
include tools/vfs_user_staging.mk
include tools/linux_vfs_combo.mk
include tools/hia_link_subviews.mk
include tools/hia_link_disjoint.mk
include tools/vfs_native_iovec.mk
include tools/vfs_native_iovec_guest.mk
include tools/linux_vfs_dispatch.mk
include tools/vfs_native_replace_syscalls.mk
include tools/vfs_unified_router_guest.mk
include tools/vfs_unified_replace_guest.mk
include tools/vfs_native_status_flags_syscalls.mk
include tools/vfs_native_dense_seek_syscalls.mk
include tools/vfs_dense_seek_guest.mk
include tools/vfs_status_flags_guest.mk
include tools/vfs_write_preflight.mk
include tools/vfs_read_preflight.mk
include tools/vfs_native_dupfd_query_syscalls.mk
include tools/vfs_dupfd_query_guest.mk
include tools/vfs_write_user.mk
include tools/vfs_write_user_guest.mk
include tools/vfs_pio_preflight.mk
include tools/vfs_write_commit.mk
include tools/vfs_read_stage.mk
include tools/vfs_native_preadv.mk
include tools/vfs_native_preadv_guest.mk
include tools/vfs_native_preadv2.mk
include tools/linux_vfs_preadv2_dispatch.mk
include tools/vfs_native_preadv2_guest.mk
include tools/vfs_native_fionread_syscalls.mk
include tools/vfs_native_fionread_dispatch.mk
include tools/vfs_fionread_guest.mk
include tools/usercopy.mk

include tools/irq_user.mk
include tools/hia_tls_prelink.mk

include tools/shared_usercopy.mk

include tools/disk_init_callback_dispatch.mk
include tools/task_lifecycle.mk
include tools/task_pair_syscall32_guest.mk
include tools/disk_init_timer_activate.mk
include tools/task_rusage_values.mk
include tools/task_cputime_values.mk
include tools/task_rusage_adjusted_snapshot.mk

.PHONY: check-task-accounting-main-integration
check-task-accounting-main-integration:
	python3 -I -S -B tools/check_task_accounting_main_integration.py

# Qualified standalone accounting and stack-v2 entry points.
include tools/task_accounting_owner.mk
include tools/task_getrusage_stack_v2.mk

include tools/vfs_open_normalized.mk
include tools/task_wait4_mapped_copyout.mk
include tools/linux_dirent64_batch.mk
include tools/ext2_dir_snapshot.mk
include tools/ext2_dir_linear.mk
include tools/ext2_typed_openat_string_v1.mk
include tools/ext2_dir_emit_batch.mk
include tools/disk_init_wait4_nochild.mk
include tools/ext2_dir_emit_guest.mk
include tools/ext2_dir_fd_owner.mk
include tools/ext2_dir_fd_owner_guest.mk
include tools/ext2_dir_owned_enumeration.mk
include tools/ext2_dir_owned_field_plan.mk
include tools/ext2_dir_owned_copyout_compile.mk
include tools/ext2_dir_copyout_functional.mk
include tools/vfs_directory_ofd.mk

# Keep the additive task-pair compiler options scoped to its explicit targets.
# Other included accounting components intentionally define empty CORE_COMPILER
# and DISJOINT_COMPILER_DIR defaults; do not inherit those into this component.
TASK_PAIR_SYSCALL32_CORE_COMPILER ?= $(HEPTA_COMPILER)
TASK_PAIR_SYSCALL32_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
.PHONY: check-task-pair-syscall32-source build-task-pair-syscall32-native test-task-pair-syscall32 verify-task-pair-syscall32-saved task-pair-syscall32-all
check-task-pair-syscall32-source build-task-pair-syscall32-native test-task-pair-syscall32 verify-task-pair-syscall32-saved task-pair-syscall32-all:
	+$(MAKE) -f tools/task_pair_syscall32.mk $@ \
		CORE_COMPILER="$(TASK_PAIR_SYSCALL32_CORE_COMPILER)" \
		DISJOINT_COMPILER_DIR="$(TASK_PAIR_SYSCALL32_DISJOINT_COMPILER_DIR)"

include tools/default_task_authority_pit_v2.mk

include tools/irq_switch.mk

include tools/default_task_pit_guest.mk

include tools/tls_taskpair_transfer_pit_v3.mk

include tools/default_task_tls_authority_pit_v3.mk

include tools/tls_taskpair_pit_v3_guest.mk

include tools/tls_taskpair_pit_wait_v4_guest.mk

include tools/directory_workspace327_native.mk

# Additive TLS task callback completion; default runtime selection is unchanged.
include tools/default_task_callback_tls_v4.mk

include tools/tls_taskpair_callback_return_v5_guest.mk
include tools/directory_workspace327_retirement.mk
include tools/directory_workspace327_retirement_qualification.mk
include tools/directory_workspace327_lease.mk

include tools/default_task_callback_complete_tls_v5.mk
include tools/ext2_dir_owned_count_budget.mk
include tools/ext2_dir_count_budget_guest.mk
include tools/ext2_dir_owned_field_plan_v2.mk

# Ordinary domain bootstrap with explicit owner v2 and saved-only replay.
-include tools/default_task_domain_bootstrap_v1.mk

include tools/workspace_lease_v1.mk


include tools/disk_init_usercopy_nonblock_v1.mk

include tools/default_task_callback_route_tls_v6.mk

# Native observation producer with direct, unchanged V6 completion.
include tools/default_task_callback_producer_tls_v7.mk

include tools/default_task_domain_bootstrap_v2.mk

include tools/ext2_dir_owned_count_budget_cpl3.mk

include tools/task_pair_bootstrap_v1.mk

include tools/directory_workspace327_claim_retirement.mk

-include tools/default_task_pair_domain_bootstrap_v1.mk

include tools/directory_workspace327_owner_v2_alias_retire.mk

# Fixed 64 MiB HIA snapshot for separately qualified directory lease callers.
include tools/x86_virtio_blk_snapshot64.mk

# Ordinary directory metadata host qualification; explicit versioned entry points.
include tools/ext2_dir_fd_stat_owner_v1.mk

# Ordinary six-object directory fstat and enumeration host qualification.
include tools/ext2_dir_fd_stat_enumeration_v1.mk

# Native stack split for directory stat and retained enumeration.
include tools/ext2_dir_fd_stat_owner_stack_v1.mk

# Typed ordinary regular-file read/pread dispatch qualification.
include tools/ext2_regular_fd_read_dispatch_v1.mk
include tools/ext2_typed_fd_v1.mk

# Ordinary captured-path typed openat source and object-graph checks.
include tools/ext2_typed_openat_v1.mk

# Ordinary supplied-value time64 source and model checks.
include tools/linux_time64_values_v1.mk

# Whole-call directory reads through the original real CPL3 capture and return.
include tools/ext2_dir_whole_call_cpl3.mk

# Ordinary native byte primitives with locked Linux reference comparisons.
include tools/linux_string_v1.mk

# Ordinary native intrusive list primitives over a bounded owned arena.
include tools/linux_list_v1.mk
include tools/linux_list_extended_v1.mk
include tools/linux_hlist_v1.mk
include tools/linux_list_partition_v1.mk
include tools/linux_hlist_insert_v1.mk
include tools/linux_list_cut_before_v1.mk
include tools/linux_list_bulk_move_v1.mk

# Device preparation composed with the complete ordinary HIA byte provider.
include tools/disk_init_device_prepare_string_v1.mk

include tools/linux_string_search_v2.mk

include tools/linux_strscpy_v1.mk

include tools/linux_string_span_v1.mk

include tools/linux_memset_words_v1.mk

include tools/linux_string_copy_v1.mk

include tools/linux_strlcat_v1.mk

include tools/linux_bitmap_bulk_word_fill_v1.mk

# Qualified word access, parsing and weights through their original native drivers.
include tools/linux_bitmap_native_v2.mk
include tools/linux_scalar_native_v2.mk
include tools/linux_crc_native_v1.mk

include tools/linux_hex_v1_native.mk

include tools/linux_string_casefold_v1.mk

include tools/linux_find_combined_bit_v1.mk

# Ordinary private execution preparation and saved observation replay.
include tools/disk_init_production_exec_v1.mk

.PHONY: test-host-link-publication
test-host-link-publication:
	$(PYTHON) -I -S -B tests/test_host_link_publication.py
test: test-host-link-publication

# Complete normal-child wait4 option handling, native execution and saved replay.
include tools/task_wait4_options_v2.mk

# Real CPL3 two-task wait4 options, complete PC/Q35 campaign and saved replay.
include tools/task_pair_wait4_options_v2.mk

# Native atomic64 conditional addition and live-counter acquisition.
include tools/linux_atomic64_unless_v1.mk

# Native signed conditional atomic64 helpers.
include tools/linux_atomic64_signed_conditional_v1.mk

# Native errno and private-ready exec continuation.
include tools/disk_init_exec_prepare_continue_v1.mk

# Native normal-child accounting commits and supplied times(2) values.
include tools/task_accounting_values_v1.mk
include tools/disk_init_getrusage_nochild_v1.mk

# Prepared shared VM source, native frame and final-image transport gates.
include tools/prepared_shared_vm_v1.mk
