# Explicit second profile. The ordinary Core v8 compiler and targets retain
# their original lock; only this target admits the kernel-profile compiler.
HEPTA_KERNEL_COMPILER_DIR ?= .toolchain/kernel-compiler
NATIVE_PIC_OUTPUT ?= build/guest-native-pic-eoi
NATIVE_PIC_PIT_OUTPUT ?= build/guest-native-pic-pit
NATIVE_IDT_PIC_PIT_OUTPUT ?= build/guest-native-idt-pic-pit
NATIVE_TSS_IDT_PIC_PIT_OUTPUT ?= build/guest-native-tss-idt-pic-pit
NATIVE_CR3_SWITCH_OUTPUT ?= build/guest-native-cr3-switch

.PHONY: test-guest-native-pic-eoi
test-guest-native-pic-eoi: $(PIT_CPL3_COMMON) build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/cr3-boot.o build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_pic_eoi.py --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_PIC_OUTPUT)"

.PHONY: test-guest-native-pic-pit
test-guest-native-pic-pit: $(PIT_CPL3_COMMON) build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/cr3-boot.o build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_pic_eoi.py --native-init --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_PIC_PIT_OUTPUT)"

.PHONY: test-guest-native-idt-pic-pit
test-guest-native-idt-pic-pit: $(PIT_CPL3_COMMON) build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/cr3-boot.o build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_pic_eoi.py --native-init --native-idt --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_IDT_PIC_PIT_OUTPUT)"

.PHONY: test-guest-native-tss-idt-pic-pit
test-guest-native-tss-idt-pic-pit: $(PIT_CPL3_COMMON) build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/cr3-boot.o build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_pic_eoi.py --native-init --native-idt --native-tss --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_TSS_IDT_PIC_PIT_OUTPUT)"

.PHONY: test-guest-native-cr3-switch
test-guest-native-cr3-switch: $(PIT_CPL3_COMMON) build/guest-pit-dispatch-ok-src.o build/guest-pit-dispatch-wrong-order-src.o build/cr3-boot.o build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_pic_eoi.py --native-init --native-idt --native-tss --native-cr3 --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_CR3_SWITCH_OUTPUT)"

# A separate startup contract; the existing SYSRET/IRQ profiles retain their gates.
NATIVE_SYSCALL_SETUP_OUTPUT ?= build/guest-native-syscall-setup
.PHONY: test-guest-native-syscall-setup
test-guest-native-syscall-setup: build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_syscall_setup.py --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_SYSCALL_SETUP_OUTPUT)"

# Terminal initial-user entry; interrupted register restoration is a separate ABI.
NATIVE_IRET_USER_OUTPUT ?= build/guest-native-iret-user
.PHONY: test-guest-native-iret-user
test-guest-native-iret-user: build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_iret_user.py --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_IRET_USER_OUTPUT)"

NATIVE_VFS_ENTRY_OUTPUT ?= build/guest-native-vfs-entry
.PHONY: test-guest-native-vfs-entry
test-guest-native-vfs-entry: build/boot-cases.bin
	$(PYTHON) -B tests/test_guest_native_vfs_entry.py --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --legacy-compiler "$(HEPTA_COMPILER)" --qemu "$(QEMU)" --output "$(NATIVE_VFS_ENTRY_OUTPUT)"
