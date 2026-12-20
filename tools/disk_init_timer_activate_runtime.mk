# Explicit runtime102 candidate; the existing default and runtime101 targets remain independent.
DISK_INIT_TIMER_ACTIVATE_RUNTIME_OUTPUT ?= build/disk-init-timer-activate-runtime
DISK_INIT_TIMER_ACTIVATE_RUNTIME_REPORT ?= $(DISK_INIT_TIMER_ACTIVATE_RUNTIME_OUTPUT)/report.json
DISK_INIT_TIMER_ACTIVATE_NATIVE_REPORT ?=
DISK_INIT_TIMER_ACTIVATE_NORMAL_OUTPUT ?= build/disk-init-timer-activate-normal

.PHONY: check-disk-init-timer-activate-runtime-source disk-init-timer-activate-runtime
.PHONY: verify-disk-init-timer-activate-runtime test-disk-init-timer-activate-normal

check-disk-init-timer-activate-runtime-source:
	$(PYTHON) -I -S -B tests/test_disk_init_timer_activate_runtime_source.py
	$(PYTHON) -I -S -B tests/test_disk_init_timer_activate_guest_contract.py

disk-init-timer-activate-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_timer_activate_runtime.py \
	  $(if $(strip $(DISK_INIT_TIMER_ACTIVATE_NATIVE_REPORT)),--native-report "$(DISK_INIT_TIMER_ACTIVATE_NATIVE_REPORT)",$(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --compact-compiler-dir "$(HEPTA_COMPACT_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)") \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_RUNTIME_OUTPUT)"

verify-disk-init-timer-activate-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_timer_activate_runtime.py \
	  --verify-only "$(DISK_INIT_TIMER_ACTIVATE_RUNTIME_REPORT)"

test-disk-init-timer-activate-normal: verify-disk-init-timer-activate-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_timer_activate_guest.py \
	  --runtime-report "$(DISK_INIT_TIMER_ACTIVATE_RUNTIME_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_NORMAL_OUTPUT)"
