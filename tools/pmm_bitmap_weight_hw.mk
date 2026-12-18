# SPDX-License-Identifier: GPL-2.0-only
# Opt-in kernel/COW integration of the measured five-object bitmap-weight chain.
# The old PMM object, its nm -u gate, and all default disk-init targets stay intact.
PMM_BITMAP_WEIGHT_KERNEL_OUTPUT ?= build/pmm-bitmap-weight-kernel
PMM_BITMAP_WEIGHT_KERNEL_COMPILER_DIR ?= $(HEPTA_LINK_VIEWS_COMPILER_DIR)
PMM_BITMAP_WEIGHT_KERNEL_PROVIDERS := \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/compile/packed.o \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/compile/provider.o \
	validation/pmm-bitmap-weight-compile-8180/original/output/compile/packed.o \
	validation/linux-bitmap-weight-native-8180/original/output/compile/provider.o
PMM_BITMAP_WEIGHT_KERNEL_FIXED := \
	src/pmm_bitmap_integrity_weight_kernel.hepta.in \
	src/pmm_bitmap_integrity_weight.hepta.in \
	validation/pmm-bitmap-weight-compile-8180/original/output/compile/consumer.o \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-elf.py \
	tools/check_pmm_weight_six_object_metadata.py.in \
	tools/bootstrap_hia_link_views.py \
	compatibility/hia-link-views-toolchain-lock.json \
	arch/x86_64/boot.S \
	arch/x86_64/linker.ld \
	tests/test_pmm_bitmap_qemu.py \
	tests/test_pmm_bitmap_weight_qemu.py \
	validation/pmm-bitmap-weight-compile-8180/original/output/report.json \
	validation/pmm-bitmap-weight-native-8180/original/output/report.json \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/compile/packed.o \
	validation/pmm-bitmap-integrity-find-bit-local-8180/original/compile/provider.o \
	validation/pmm-bitmap-weight-compile-8180/original/output/compile/packed.o \
	validation/linux-bitmap-weight-native-8180/original/output/compile/provider.o
PMM_BITMAP_WEIGHT_KERNEL_QUALIFICATION := $(addprefix $(PMM_BITMAP_WEIGHT_KERNEL_COMPILER_DIR)/,report.json compiler-seed compiler compiler-rebuilt-1 compiler-rebuilt-2 candidate/candidate-seed.hepta candidate/candidate-self.hepta)
PMM_BITMAP_WEIGHT_KERNEL_OBJECTS := $(PMM_BITMAP_WEIGHT_KERNEL_OUTPUT)/consumer.o $(PMM_BITMAP_WEIGHT_KERNEL_PROVIDERS)

.PHONY: build-pmm-bitmap-weight-kernel test-pmm-bitmap-weight-hw
build-pmm-bitmap-weight-kernel: $(PMM_BITMAP_WEIGHT_KERNEL_OUTPUT)/consumer.o

$(PMM_BITMAP_WEIGHT_KERNEL_OUTPUT)/consumer.o: tools/build_pmm_bitmap_weight_kernel.py tools/pmm_bitmap_weight_kernel.json $(PMM_BITMAP_WEIGHT_KERNEL_FIXED) $(PMM_BITMAP_WEIGHT_KERNEL_QUALIFICATION) | build
	$(PYTHON) -I -S -B tools/build_pmm_bitmap_weight_kernel.py --compiler-dir "$(PMM_BITMAP_WEIGHT_KERNEL_COMPILER_DIR)" --output "$(PMM_BITMAP_WEIGHT_KERNEL_OUTPUT)"

build/pmm-bitmap-weight-hw.elf: build/boot-pmm-bitmap-hw.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -Map "$@.map" -o "$@" build/boot-pmm-bitmap-hw.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS)

build/pmm-bitmap-weight-free-stale.elf: build/boot-pmm-bitmap-free-stale.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -Map "$@.map" -o "$@" build/boot-pmm-bitmap-free-stale.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS)

build/pmm-bitmap-weight-reserved-missing.elf: build/boot-pmm-bitmap-reserved-missing.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -Map "$@.map" -o "$@" build/boot-pmm-bitmap-reserved-missing.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS)

build/pmm-bitmap-weight-tail-dirty.elf: build/boot-pmm-bitmap-tail-dirty.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS) arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -Map "$@.map" -o "$@" build/boot-pmm-bitmap-tail-dirty.o $(PMM_BITMAP_HW_SUPPORT) $(PMM_BITMAP_WEIGHT_KERNEL_OBJECTS)

# Preserve the original dishonest-PMM observation control. It intentionally
# substitutes the original no-op object and must stop before COW publication.
build/pmm-bitmap-weight-noop.elf: build/boot-pmm-bitmap-noop.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-dishonest-boot.o arch/x86_64/linker.ld
	ld -nostdlib -z noexecstack -z max-page-size=0x1000 -T arch/x86_64/linker.ld -Map "$@.map" -o "$@" build/boot-pmm-bitmap-noop.o $(PMM_BITMAP_HW_SUPPORT) build/pmm-bitmap-dishonest-boot.o

build/pmm-bitmap-weight-%-multiboot.elf: build/pmm-bitmap-weight-%.elf
	objcopy -O elf32-i386 "$<" "$@"

test-pmm-bitmap-weight-hw: build/pmm-bitmap-weight-hw-multiboot.elf build/pmm-bitmap-weight-free-stale-multiboot.elf build/pmm-bitmap-weight-reserved-missing-multiboot.elf build/pmm-bitmap-weight-tail-dirty-multiboot.elf build/pmm-bitmap-weight-noop-multiboot.elf
	timeout 180 $(PYTHON) tests/test_pmm_bitmap_weight_qemu.py --qemu "$(QEMU)"
