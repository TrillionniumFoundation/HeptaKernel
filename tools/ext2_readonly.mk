# Native read-only ext2 parsing against independently authored e2fsprogs images.
NATIVE_EXT2_READONLY_OUTPUT ?= build/native-ext2-readonly

.PHONY: test-native-ext2-readonly

test-native-ext2-readonly:
	$(PYTHON) -B tests/test_ext2_readonly.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_READONLY_OUTPUT)"
