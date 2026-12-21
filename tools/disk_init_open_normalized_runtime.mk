# Explicit normalized-open candidate. Historical disk-init-runtime stays selected.
DISK_INIT_OPEN_NORMALIZED_OUTPUT ?= build/disk-init-open-normalized-runtime
DISK_INIT_OPEN_NORMALIZED_REPORT ?=
disk_init_open_normalized_report = $(if $(strip $(DISK_INIT_OPEN_NORMALIZED_REPORT)),$(DISK_INIT_OPEN_NORMALIZED_REPORT),$(DISK_INIT_OPEN_NORMALIZED_OUTPUT)/report.json)
DISK_INIT_OPEN_NORMALIZED_TEST_OUTPUT ?= build/disk-init-open-normalized-guest
DISK_INIT_OPEN_NORMALIZED_PREPARE_OUTPUT ?= build/disk-init-open-normalized-programs

.PHONY: disk-init-open-normalized-runtime verify-disk-init-open-normalized-runtime
.PHONY: test-disk-init-open-normalized-runtime test-disk-init-open-normalized-contract
.PHONY: prepare-disk-init-open-normalized-programs

ifneq ($(strip $(DISK_INIT_OPEN_NORMALIZED_REPORT)),)
disk-init-open-normalized-runtime:
	$(PYTHON) -B tools/build_disk_init_open_normalized_runtime.py --verify-only "$(disk_init_open_normalized_report)"
else
disk-init-open-normalized-runtime: disk-init-runtime
	$(PYTHON) -B tools/build_disk_init_open_normalized_runtime.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  --baseline-report "$(disk_init_runtime_report)" --output "$(DISK_INIT_OPEN_NORMALIZED_OUTPUT)"
endif

verify-disk-init-open-normalized-runtime:
	$(PYTHON) -B tools/build_disk_init_open_normalized_runtime.py --verify-only "$(disk_init_open_normalized_report)"

test-disk-init-open-normalized-runtime: disk-init-open-normalized-runtime
	$(PYTHON) -B tests/test_disk_init_open_normalized_runtime.py \
	  --runtime-report "$(disk_init_open_normalized_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OPEN_NORMALIZED_TEST_OUTPUT)"

test-disk-init-open-normalized-contract:
	$(PYTHON) -B tests/test_disk_init_open_normalized_contract.py

prepare-disk-init-open-normalized-programs:
	$(PYTHON) -B tests/test_disk_init_open_normalized_runtime.py --prepare-only --output "$(DISK_INIT_OPEN_NORMALIZED_PREPARE_OUTPUT)"
