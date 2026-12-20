# Explicit runtime103; preserve the independent default, runtime101 and runtime102 targets.
DISK_INIT_LOADER_RETIRE_START_RUNTIME_OUTPUT ?= build/disk-init-loader-retire-start-runtime
DISK_INIT_LOADER_RETIRE_START_RUNTIME_REPORT ?= $(DISK_INIT_LOADER_RETIRE_START_RUNTIME_OUTPUT)/report.json
DISK_INIT_LOADER_RETIRE_START_NATIVE_REPORT ?=
DISK_INIT_LOADER_RETIRE_START_NORMAL_OUTPUT ?= build/disk-init-loader-retire-start-normal

.PHONY: check-disk-init-loader-retire-start-runtime-source disk-init-loader-retire-start-runtime
.PHONY: verify-disk-init-loader-retire-start-runtime test-disk-init-loader-retire-start-normal

check-disk-init-loader-retire-start-runtime-source:
	$(PYTHON) -I -S -B tests/test_disk_init_loader_retire_start_runtime_source.py
	$(PYTHON) -I -S -B tests/test_disk_init_loader_retire_start_guest_contract.py

disk-init-loader-retire-start-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_loader_retire_start_runtime.py \
	  $(if $(strip $(DISK_INIT_LOADER_RETIRE_START_NATIVE_REPORT)),--native-report "$(DISK_INIT_LOADER_RETIRE_START_NATIVE_REPORT)",$(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --compact-compiler-dir "$(HEPTA_COMPACT_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)") \
	  --output "$(DISK_INIT_LOADER_RETIRE_START_RUNTIME_OUTPUT)"

verify-disk-init-loader-retire-start-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_loader_retire_start_runtime.py \
	  --verify-only "$(DISK_INIT_LOADER_RETIRE_START_RUNTIME_REPORT)"

test-disk-init-loader-retire-start-normal: verify-disk-init-loader-retire-start-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_loader_retire_start_guest.py \
	  --runtime-report "$(DISK_INIT_LOADER_RETIRE_START_RUNTIME_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_LOADER_RETIRE_START_NORMAL_OUTPUT)"
