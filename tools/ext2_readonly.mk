# Native read-only ext2 parsing against independently authored e2fsprogs images.
NATIVE_EXT2_READONLY_OUTPUT ?= build/native-ext2-readonly
NATIVE_EXT2_LARGE_DIRECTORIES_OUTPUT ?= build/native-ext2-large-directories
NATIVE_EXT2_LARGE_DIRECTORIES_GUEST_OUTPUT ?= build/native-ext2-large-directories-guest
NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_OUTPUT ?= build/native-ext2-large-directories-e2fsprogs
NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_GUEST_OUTPUT ?= build/native-ext2-large-directories-e2fsprogs-guest

.PHONY: test-native-ext2-readonly test-native-ext2-large-directories test-native-ext2-large-directories-virtio
.PHONY: test-native-ext2-large-directories-e2fsprogs test-native-ext2-large-directories-e2fsprogs-virtio

test-native-ext2-readonly:
	$(PYTHON) -B tests/test_ext2_readonly.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_READONLY_OUTPUT)"

test-native-ext2-large-directories:
	$(PYTHON) -B tests/test_ext2_large_directories.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_LARGE_DIRECTORIES_OUTPUT)"

test-native-ext2-large-directories-virtio:
	$(PYTHON) -B tests/test_x86_ext2_large_directories.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_LARGE_DIRECTORIES_GUEST_OUTPUT)"

test-native-ext2-large-directories-e2fsprogs:
	$(PYTHON) -B tests/test_ext2_large_directories_e2fsprogs.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_OUTPUT)"

test-native-ext2-large-directories-e2fsprogs-virtio:
	$(PYTHON) -B tests/test_x86_ext2_large_directories.py --e2fsprogs \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_GUEST_OUTPUT)"
