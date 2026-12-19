# The separately released timer caller compiler preserves all existing producers.
HEPTA_TIMERCALL_COMPILER_DIR ?= build/timercall-compiler
DISK_INIT_TIMER_ACTIVATE_OUTPUT ?= build/disk-init-timer-activate-component
DISK_INIT_TIMER_ACTIVATE_TEST_OUTPUT ?= build/disk-init-timer-activate-host
DISK_INIT_TIMER_ACTIVATE_STACK_OUTPUT ?= build/disk-init-timer-activate-stack

.PHONY: disk-init-timer-activate test-native-disk-init-timer-activate
disk-init-timer-activate:
	$(PYTHON) -I -S -B tests/disk_init_timer_activate_build_support.py \
	  --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_OUTPUT)"

test-native-disk-init-timer-activate: disk-init-timer-activate
	$(PYTHON) -I -S -B tests/test_disk_init_timer_activate.py \
	  --native-report "$(DISK_INIT_TIMER_ACTIVATE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tools/check_disk_init_timer_activate_stack.py \
	  --native-report "$(DISK_INIT_TIMER_ACTIVATE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_STACK_OUTPUT)"
