# Explicit runtime101 candidate. The default disk-init runtime stays separate.
HEPTA_COMPACT_COMPILER_DIR ?= .toolchain/compact-compiler
DISK_INIT_IMPORT_START_RUNTIME_OUTPUT ?= build/disk-init-import-start-runtime
DISK_INIT_IMPORT_START_RUNTIME_REPORT ?= $(DISK_INIT_IMPORT_START_RUNTIME_OUTPUT)/report.json
DISK_INIT_IMPORT_START_NORMAL_OUTPUT ?= build/disk-init-import-start-normal
DISK_INIT_IMPORT_START_NATIVE_REPORT ?=

.PHONY: check-disk-init-import-start-guest-source disk-init-import-start-runtime
.PHONY: verify-disk-init-import-start-runtime test-disk-init-import-start-normal

check-disk-init-import-start-guest-source:
	$(PYTHON) -B tests/test_disk_init_import_start_guest_contract.py

disk-init-import-start-runtime:
	$(PYTHON) -B tools/build_disk_init_import_start_runtime.py \
	  $(if $(strip $(DISK_INIT_IMPORT_START_NATIVE_REPORT)),--native-report "$(DISK_INIT_IMPORT_START_NATIVE_REPORT)",$(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --compact-compiler-dir "$(HEPTA_COMPACT_COMPILER_DIR)") \
	  --output "$(DISK_INIT_IMPORT_START_RUNTIME_OUTPUT)"

verify-disk-init-import-start-runtime:
	$(PYTHON) -B tools/build_disk_init_import_start_runtime.py \
	  --verify-only "$(DISK_INIT_IMPORT_START_RUNTIME_REPORT)"

test-disk-init-import-start-normal: verify-disk-init-import-start-runtime
	$(PYTHON) -B tests/test_disk_init_import_start_guest.py \
	  --runtime-report "$(DISK_INIT_IMPORT_START_RUNTIME_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_IMPORT_START_NORMAL_OUTPUT)"
