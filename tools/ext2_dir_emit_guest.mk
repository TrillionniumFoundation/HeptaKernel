# Bounded five-object HIA ext2 guest on the pinned PC/Q35 emulator runtime.
EXT2_EMIT_GUEST_PYTHON ?= python3
EXT2_EMIT_GUEST_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_EMIT_GUEST_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_EMIT_GUEST_KERNEL_COMPILER_DIR ?= build/hia-kernel-bootstrap
EXT2_EMIT_GUEST_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_EMIT_GUEST_QEMU ?= build/qualified-qemu/runtime/run-qemu
EXT2_EMIT_GUEST_QEMU_BINARY ?= build/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
EXT2_EMIT_GUEST_OUTPUT ?= build/native-ext2-dir-emit-guest
EXT2_EMIT_GUEST_SAVED_OUTPUT ?= build/native-ext2-dir-emit-guest-saved

.PHONY: test-x86-ext2-dir-emit test-x86-ext2-dir-emit-verify
test-x86-ext2-dir-emit:
	$(EXT2_EMIT_GUEST_PYTHON) -I -S -B tests/test_x86_ext2_dir_emit.py --core-compiler "$(EXT2_EMIT_GUEST_CORE_COMPILER)" --views-compiler-dir "$(EXT2_EMIT_GUEST_VIEWS_COMPILER_DIR)" --kernel-compiler-dir "$(EXT2_EMIT_GUEST_KERNEL_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_EMIT_GUEST_DISJOINT_COMPILER_DIR)" --qemu "$(EXT2_EMIT_GUEST_QEMU)" --qemu-binary "$(EXT2_EMIT_GUEST_QEMU_BINARY)" --output "$(EXT2_EMIT_GUEST_OUTPUT)"

test-x86-ext2-dir-emit-verify:
	$(EXT2_EMIT_GUEST_PYTHON) -I -S -B tests/test_x86_ext2_dir_emit.py --verify-only "$(EXT2_EMIT_GUEST_OUTPUT)/report.json" --output "$(EXT2_EMIT_GUEST_SAVED_OUTPUT)"
