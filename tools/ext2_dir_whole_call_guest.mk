# SPDX-License-Identifier: GPL-2.0-only
# Fixed mapped, read-only filesystem cases; each output directory must be fresh.
EXT2_DIR_WHOLE_CALL_GUEST_PYTHON ?= python3
EXT2_DIR_WHOLE_CALL_GUEST_CORE ?= .toolchain/core-compiler/native-compiler-rebuilt-2
EXT2_DIR_WHOLE_CALL_GUEST_VIEWS ?= .toolchain/views-compiler
EXT2_DIR_WHOLE_CALL_GUEST_KERNEL ?= .toolchain/kernel-compiler
EXT2_DIR_WHOLE_CALL_GUEST_DISJOINT ?= .toolchain/disjoint-compiler
EXT2_DIR_WHOLE_CALL_GUEST_USER_VIEWS ?= .toolchain/user-views-compiler
EXT2_DIR_WHOLE_CALL_GUEST_QEMU ?= qemu-system-x86_64
EXT2_DIR_WHOLE_CALL_GUEST_QEMU_BINARY ?= $(EXT2_DIR_WHOLE_CALL_GUEST_QEMU)
EXT2_DIR_WHOLE_CALL_GUEST_GRAPH ?= build/native-ext2-dir-whole-call-graph
EXT2_DIR_WHOLE_CALL_GUEST_OUTPUT ?= build/native-ext2-dir-whole-call-guest
EXT2_DIR_WHOLE_CALL_GUEST_SAVED_OUTPUT ?= build/native-ext2-dir-whole-call-guest-saved

.PHONY: native-ext2-dir-whole-call-guest-graph native-ext2-dir-whole-call-guest native-ext2-dir-whole-call-guest-verify
native-ext2-dir-whole-call-guest-graph:
	$(EXT2_DIR_WHOLE_CALL_GUEST_PYTHON) -I -S -B tests/ext2_dir_whole_call_guest_support.py \
	  --core-compiler "$(EXT2_DIR_WHOLE_CALL_GUEST_CORE)" --views-compiler-dir "$(EXT2_DIR_WHOLE_CALL_GUEST_VIEWS)" \
	  --kernel-compiler-dir "$(EXT2_DIR_WHOLE_CALL_GUEST_KERNEL)" --disjoint-compiler-dir "$(EXT2_DIR_WHOLE_CALL_GUEST_DISJOINT)" \
	  --user-views-compiler-dir "$(EXT2_DIR_WHOLE_CALL_GUEST_USER_VIEWS)" --output "$(EXT2_DIR_WHOLE_CALL_GUEST_GRAPH)"

native-ext2-dir-whole-call-guest:
	$(EXT2_DIR_WHOLE_CALL_GUEST_PYTHON) -I -S -B tests/test_ext2_dir_whole_call_guest.py \
	  --graph-report "$(EXT2_DIR_WHOLE_CALL_GUEST_GRAPH)/report.json" --core-compiler "$(EXT2_DIR_WHOLE_CALL_GUEST_CORE)" \
	  --qemu "$(EXT2_DIR_WHOLE_CALL_GUEST_QEMU)" --qemu-binary "$(EXT2_DIR_WHOLE_CALL_GUEST_QEMU_BINARY)" \
	  --output "$(EXT2_DIR_WHOLE_CALL_GUEST_OUTPUT)"

native-ext2-dir-whole-call-guest-verify:
	$(EXT2_DIR_WHOLE_CALL_GUEST_PYTHON) -I -S -B tests/test_ext2_dir_whole_call_guest.py \
	  --verify-only "$(EXT2_DIR_WHOLE_CALL_GUEST_OUTPUT)/report.json" --output "$(EXT2_DIR_WHOLE_CALL_GUEST_SAVED_OUTPUT)"

