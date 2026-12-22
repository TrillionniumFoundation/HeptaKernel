# SPDX-License-Identifier: GPL-2.0-only
# Fixed mapped, read-only filesystem cases; each output directory must be fresh.
EXT2_DIR_FUNCTIONAL_PYTHON ?= python3
EXT2_DIR_FUNCTIONAL_CORE ?= .toolchain/core-compiler/native-compiler-rebuilt-2
EXT2_DIR_FUNCTIONAL_VIEWS ?= .toolchain/views-compiler
EXT2_DIR_FUNCTIONAL_KERNEL ?= .toolchain/kernel-compiler
EXT2_DIR_FUNCTIONAL_DISJOINT ?= .toolchain/disjoint-compiler
EXT2_DIR_FUNCTIONAL_USER_VIEWS ?= .toolchain/user-views-compiler
EXT2_DIR_FUNCTIONAL_QEMU ?= qemu-system-x86_64
EXT2_DIR_FUNCTIONAL_QEMU_BINARY ?= $(EXT2_DIR_FUNCTIONAL_QEMU)
EXT2_DIR_FUNCTIONAL_GRAPH ?= build/native-ext2-dir-copyout-graph
EXT2_DIR_FUNCTIONAL_OUTPUT ?= build/native-ext2-dir-copyout-functional
EXT2_DIR_FUNCTIONAL_SAVED_OUTPUT ?= build/native-ext2-dir-copyout-functional-saved

.PHONY: native-ext2-dir-copyout-functional-graph native-ext2-dir-copyout-functional native-ext2-dir-copyout-functional-verify
native-ext2-dir-copyout-functional-graph:
	$(EXT2_DIR_FUNCTIONAL_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_guest_support.py \
	  --core-compiler "$(EXT2_DIR_FUNCTIONAL_CORE)" --views-compiler-dir "$(EXT2_DIR_FUNCTIONAL_VIEWS)" \
	  --kernel-compiler-dir "$(EXT2_DIR_FUNCTIONAL_KERNEL)" --disjoint-compiler-dir "$(EXT2_DIR_FUNCTIONAL_DISJOINT)" \
	  --user-views-compiler-dir "$(EXT2_DIR_FUNCTIONAL_USER_VIEWS)" --output "$(EXT2_DIR_FUNCTIONAL_GRAPH)"

native-ext2-dir-copyout-functional:
	$(EXT2_DIR_FUNCTIONAL_PYTHON) -I -S -B tests/test_ext2_dir_copyout_functional.py \
	  --graph-report "$(EXT2_DIR_FUNCTIONAL_GRAPH)/report.json" --core-compiler "$(EXT2_DIR_FUNCTIONAL_CORE)" \
	  --qemu "$(EXT2_DIR_FUNCTIONAL_QEMU)" --qemu-binary "$(EXT2_DIR_FUNCTIONAL_QEMU_BINARY)" \
	  --output "$(EXT2_DIR_FUNCTIONAL_OUTPUT)"

native-ext2-dir-copyout-functional-verify:
	$(EXT2_DIR_FUNCTIONAL_PYTHON) -I -S -B tests/test_ext2_dir_copyout_functional.py \
	  --verify-only "$(EXT2_DIR_FUNCTIONAL_OUTPUT)/report.json" --output "$(EXT2_DIR_FUNCTIONAL_SAVED_OUTPUT)"
