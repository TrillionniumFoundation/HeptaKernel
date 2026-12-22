# Explicit ordinary wait4 output stages; independent of the default image.
TASK_WAIT4_COPYOUT_PYTHON ?= python3
TASK_WAIT4_COPYOUT_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAIT4_COPYOUT_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAIT4_COPYOUT_PREPARED_OUTPUT ?= build/task-wait4-mapped-copyout-prepared
TASK_WAIT4_COPYOUT_NATIVE_OUTPUT ?= build/task-wait4-mapped-copyout-native
TASK_WAIT4_COPYOUT_NATIVE_REPORT ?= $(TASK_WAIT4_COPYOUT_NATIVE_OUTPUT)/report.json
TASK_WAIT4_COPYOUT_HOST_OUTPUT ?= build/task-wait4-mapped-copyout-host
TASK_WAIT4_COPYOUT_HOST_REPORT ?= $(TASK_WAIT4_COPYOUT_HOST_OUTPUT)/report.json
.PHONY: check-task-wait4-mapped-copyout-source test-task-wait4-mapped-copyout-oracle prepare-task-wait4-mapped-copyout build-task-wait4-mapped-copyout-native verify-task-wait4-mapped-copyout-native test-task-wait4-mapped-copyout verify-task-wait4-mapped-copyout-saved
check-task-wait4-mapped-copyout-source:
	"$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tools/author_task_wait4_mapped_copyout.py --check src/task_wait4_mapped_copyout.hepta
test-task-wait4-mapped-copyout-oracle:
	"$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/test_task_wait4_mapped_copyout_oracle.py
prepare-task-wait4-mapped-copyout:
	"$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/test_task_wait4_mapped_copyout.py --prepare-only --output "$(TASK_WAIT4_COPYOUT_PREPARED_OUTPUT)"
build-task-wait4-mapped-copyout-native:
	timeout 2400 "$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/task_wait4_mapped_copyout_build_support.py --core-compiler "$(TASK_WAIT4_COPYOUT_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_WAIT4_COPYOUT_DISJOINT_COMPILER_DIR)" --output "$(TASK_WAIT4_COPYOUT_NATIVE_OUTPUT)"
verify-task-wait4-mapped-copyout-native:
	timeout 600 "$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/task_wait4_mapped_copyout_build_support.py --verify-only "$(TASK_WAIT4_COPYOUT_NATIVE_REPORT)"
test-task-wait4-mapped-copyout:
	timeout 9000 "$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/test_task_wait4_mapped_copyout.py --native-report "$(TASK_WAIT4_COPYOUT_NATIVE_REPORT)" --output "$(TASK_WAIT4_COPYOUT_HOST_OUTPUT)"
verify-task-wait4-mapped-copyout-saved:
	timeout 1800 "$(TASK_WAIT4_COPYOUT_PYTHON)" -I -S -B tests/test_task_wait4_mapped_copyout.py --verify-only "$(TASK_WAIT4_COPYOUT_HOST_REPORT)"
