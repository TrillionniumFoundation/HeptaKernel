# Bounded six-object HIA directory FD guest on the pinned PC/Q35 emulator runtime.
EXT2_FD_OWNER_GUEST_PYTHON ?= python3
EXT2_FD_OWNER_GUEST_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_FD_OWNER_GUEST_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_FD_OWNER_GUEST_KERNEL_COMPILER_DIR ?= build/hia-kernel-bootstrap
EXT2_FD_OWNER_GUEST_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_FD_OWNER_GUEST_QEMU ?= build/qualified-qemu/runtime/run-qemu
EXT2_FD_OWNER_GUEST_QEMU_BINARY ?= build/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
EXT2_FD_OWNER_GUEST_OUTPUT ?= build/native-ext2-dir-fd-owner-guest
EXT2_FD_OWNER_GUEST_SAVED_OUTPUT ?= build/native-ext2-dir-fd-owner-guest-saved

.PHONY: test-x86-ext2-dir-fd-owner test-x86-ext2-dir-fd-owner-verify
test-x86-ext2-dir-fd-owner:
	$(EXT2_FD_OWNER_GUEST_PYTHON) -I -S -B tests/test_x86_ext2_dir_fd_owner.py --core-compiler "$(EXT2_FD_OWNER_GUEST_CORE_COMPILER)" --views-compiler-dir "$(EXT2_FD_OWNER_GUEST_VIEWS_COMPILER_DIR)" --kernel-compiler-dir "$(EXT2_FD_OWNER_GUEST_KERNEL_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_FD_OWNER_GUEST_DISJOINT_COMPILER_DIR)" --qemu "$(EXT2_FD_OWNER_GUEST_QEMU)" --qemu-binary "$(EXT2_FD_OWNER_GUEST_QEMU_BINARY)" --output "$(EXT2_FD_OWNER_GUEST_OUTPUT)"

test-x86-ext2-dir-fd-owner-verify:
	$(EXT2_FD_OWNER_GUEST_PYTHON) -I -S -B tests/test_x86_ext2_dir_fd_owner.py --verify-only "$(EXT2_FD_OWNER_GUEST_OUTPUT)/report.json" --output "$(EXT2_FD_OWNER_GUEST_SAVED_OUTPUT)"
