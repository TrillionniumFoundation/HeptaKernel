# Standalone native Linux x86 VMA flag/permission-plan gate.
PYTHON ?= python3
VMA_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
VMA_OUTPUT ?= build/native-linux-x86-vma-flags-v1
.PHONY: test-native-linux-x86-vma-flags
test-native-linux-x86-vma-flags:
	$(PYTHON) -I -B tests/test_linux_x86_vma_flags_v1_native.py \
	  --compiler "$(VMA_COMPILER)" --output "$(VMA_OUTPUT)"
