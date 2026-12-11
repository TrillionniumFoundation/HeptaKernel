# Native HIA admission of the actual loader handoff and fixed runtime resources.
NATIVE_DISK_BOOT_MEMORY_OUTPUT ?= build/native-disk-boot-memory

.PHONY: test-native-disk-boot-memory
test-native-disk-boot-memory:
	$(PYTHON) -B tests/test_disk_boot_memory.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(NATIVE_DISK_BOOT_MEMORY_OUTPUT)"
