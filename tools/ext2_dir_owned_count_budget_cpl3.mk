# Explicit isolated count-budget CPL3 guest; no default graph selection.
EXT2_DIR_CPL3_ROOT ?= build/ext2-dir-count-budget-cpl3
.PHONY: native-ext2-dir-count-budget-cpl3 native-ext2-dir-count-budget-cpl3-verify
native-ext2-dir-count-budget-cpl3:
	$(PYTHON) -I -S -B tests/test_ext2_dir_owned_count_budget_cpl3.py --graph-report "$(EXT2_DIR_CPL3_GRAPH)" --core-compiler "$(EXT2_DIR_CPL3_CORE)" --qemu "$(EXT2_DIR_CPL3_QEMU)" --qemu-binary "$(EXT2_DIR_CPL3_QEMU_BINARY)" --output "$(EXT2_DIR_CPL3_ROOT)/native"
native-ext2-dir-count-budget-cpl3-verify:
	$(PYTHON) -I -S -B tests/test_ext2_dir_owned_count_budget_cpl3.py --verify-only "$(EXT2_DIR_CPL3_ROOT)/native/report.json" --output "$(EXT2_DIR_CPL3_ROOT)/saved"
