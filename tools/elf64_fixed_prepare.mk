# Native fixed-layout ELF preparation; CPU mapping/entry is a separate owner.
NATIVE_ELF64_FIXED_PREPARE_OUTPUT ?= build/native-elf64-fixed-prepare

.PHONY: test-native-elf64-fixed-prepare
test-native-elf64-fixed-prepare:
	$(PYTHON) -B tests/test_elf64_fixed_prepare.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(NATIVE_ELF64_FIXED_PREPARE_OUTPUT)"
