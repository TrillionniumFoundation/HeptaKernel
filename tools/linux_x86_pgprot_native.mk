# Standalone native x86 Linux protection template gate.
PYTHON ?= python3
PGPROT_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
PGPROT_OUTPUT ?= build/native-linux-x86-pgprot-v1
.PHONY: test-native-linux-x86-pgprot
test-native-linux-x86-pgprot:
	$(PYTHON) -I -B tests/test_linux_x86_pgprot_v1_native.py \
	  --compiler "$(PGPROT_COMPILER)" --output "$(PGPROT_OUTPUT)"
