# SPDX-License-Identifier: GPL-2.0-only
# Explicit real-CPL3 whole-call directory graph; every output must be fresh.
EXT2_DIR_WHOLE_CPL3_PYTHON ?= python3
EXT2_DIR_WHOLE_CPL3_CORE ?= .toolchain/core-compiler/native-compiler-rebuilt-2
EXT2_DIR_WHOLE_CPL3_VIEWS ?= .toolchain/views-compiler
EXT2_DIR_WHOLE_CPL3_KERNEL ?= .toolchain/kernel-compiler
EXT2_DIR_WHOLE_CPL3_CAPTURE ?= .toolchain/capture-compiler
EXT2_DIR_WHOLE_CPL3_DISJOINT ?= .toolchain/disjoint-compiler
EXT2_DIR_WHOLE_CPL3_USER_VIEWS ?= .toolchain/user-views-compiler
EXT2_DIR_WHOLE_CPL3_QEMU ?= .toolchain/qualified-qemu/run-qemu
EXT2_DIR_WHOLE_CPL3_QEMU_BINARY ?= .toolchain/qualified-qemu/usr/bin/qemu-system-x86_64
EXT2_DIR_WHOLE_CPL3_ROOT ?= build/ext2-dir-whole-call-cpl3
EXT2_DIR_WHOLE_CPL3_ENTRY ?= $(EXT2_DIR_WHOLE_CPL3_ROOT)/entry
EXT2_DIR_WHOLE_CPL3_GRAPH ?= $(EXT2_DIR_WHOLE_CPL3_ROOT)/graph
EXT2_DIR_WHOLE_CPL3_NATIVE ?= $(EXT2_DIR_WHOLE_CPL3_ROOT)/native
EXT2_DIR_WHOLE_CPL3_SAVED ?= $(EXT2_DIR_WHOLE_CPL3_ROOT)/saved

.PHONY: native-ext2-dir-whole-call-cpl3-entry native-ext2-dir-whole-call-cpl3-graph native-ext2-dir-whole-call-cpl3 native-ext2-dir-whole-call-cpl3-verify native-ext2-dir-whole-call-cpl3-controls

native-ext2-dir-whole-call-cpl3-entry:
	$(EXT2_DIR_WHOLE_CPL3_PYTHON) -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \
	  --kernel-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_KERNEL)" \
	  --capture-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_CAPTURE)" --output "$(EXT2_DIR_WHOLE_CPL3_ENTRY)"

native-ext2-dir-whole-call-cpl3-graph:
	$(EXT2_DIR_WHOLE_CPL3_PYTHON) -I -S -B tests/ext2_dir_whole_call_cpl3_build.py \
	  --core-compiler "$(EXT2_DIR_WHOLE_CPL3_CORE)" --views-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_VIEWS)" \
	  --kernel-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_KERNEL)" --disjoint-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_DISJOINT)" \
	  --user-views-compiler-dir "$(EXT2_DIR_WHOLE_CPL3_USER_VIEWS)" \
	  --entry-report "$(EXT2_DIR_WHOLE_CPL3_ENTRY)/report.json" --output "$(EXT2_DIR_WHOLE_CPL3_GRAPH)"

native-ext2-dir-whole-call-cpl3:
	$(EXT2_DIR_WHOLE_CPL3_PYTHON) -I -S -B tests/test_ext2_dir_whole_call_cpl3.py \
	  --graph-report "$(EXT2_DIR_WHOLE_CPL3_GRAPH)/report.json" --core-compiler "$(EXT2_DIR_WHOLE_CPL3_CORE)" \
	  --qemu "$(EXT2_DIR_WHOLE_CPL3_QEMU)" --qemu-binary "$(EXT2_DIR_WHOLE_CPL3_QEMU_BINARY)" \
	  --output "$(EXT2_DIR_WHOLE_CPL3_NATIVE)"

native-ext2-dir-whole-call-cpl3-verify:
	$(EXT2_DIR_WHOLE_CPL3_PYTHON) -I -S -B tests/test_ext2_dir_whole_call_cpl3.py \
	  --verify-only "$(EXT2_DIR_WHOLE_CPL3_NATIVE)/report.json" --output "$(EXT2_DIR_WHOLE_CPL3_SAVED)"

native-ext2-dir-whole-call-cpl3-controls:
	$(EXT2_DIR_WHOLE_CPL3_PYTHON) -I -S -B tests/test_ext2_dir_whole_call_cpl3_controls.py \
	  --report "$(EXT2_DIR_WHOLE_CPL3_NATIVE)/report.json" --output "$(EXT2_DIR_WHOLE_CPL3_ROOT)/controls"
