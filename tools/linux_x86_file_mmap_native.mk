# Standalone gate for native Linux x86 file-backed mmap plan.
PYTHON ?= python3
FILE_MMAP_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
FILE_MMAP_OUTPUT ?= build/native-linux-x86-file-mmap-v1
.PHONY: test-native-linux-x86-file-mmap
test-native-linux-x86-file-mmap:
	$(PYTHON) -I -B tests/test_linux_x86_file_mmap_v1_native.py \
	  --compiler "$(FILE_MMAP_COMPILER)" --output "$(FILE_MMAP_OUTPUT)"
