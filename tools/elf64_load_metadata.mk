# Native ELF admission plus explicit entry/program-header metadata publication.
NATIVE_ELF64_LOAD_METADATA_OUTPUT ?= build/native-elf64-load-metadata

.PHONY: test-native-elf64-load-metadata
test-native-elf64-load-metadata:
	$(PYTHON) -B tests/test_elf64_load_metadata.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_ELF64_LOAD_METADATA_OUTPUT)"
