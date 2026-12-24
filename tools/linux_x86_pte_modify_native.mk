# Standalone gate for native Linux x86 PTE modification/PFN family.
PYTHON ?= python3
PTE_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
PTE_OUTPUT ?= build/native-linux-x86-pte-modify-v1
.PHONY: test-native-linux-x86-pte-modify
test-native-linux-x86-pte-modify:
	$(PYTHON) -I -B tests/test_linux_x86_pte_modify_v1_native.py \
	  --compiler "$(PTE_COMPILER)" --output "$(PTE_OUTPUT)"
