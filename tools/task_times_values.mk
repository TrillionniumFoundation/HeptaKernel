# Independent opt-in stages. No existing default or router target is changed.
TASK_TIMES_VALUES_PYTHON ?= python3.12
TASK_TIMES_VALUES_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_TIMES_VALUES_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_TIMES_VALUES_PREPARED_OUTPUT ?= build/task-times-values-prepared
TASK_TIMES_VALUES_NATIVE_OUTPUT ?= build/task-times-values-native
TASK_TIMES_VALUES_NATIVE_REPORT ?= $(TASK_TIMES_VALUES_NATIVE_OUTPUT)/report.json
TASK_TIMES_VALUES_STACK_CONTROLS_OUTPUT ?= $(TASK_TIMES_VALUES_NATIVE_OUTPUT)-stack-controls
TASK_TIMES_VALUES_HOST_OUTPUT ?= build/task-times-values-host
TASK_TIMES_VALUES_HOST_REPORT ?= $(TASK_TIMES_VALUES_HOST_OUTPUT)/report.json
TASK_TIMES_VALUES_TIMEOUT ?= timeout
TASK_TIMES_VALUES_HOST_SECONDS ?= 3600

.PHONY: check-task-times-values-stack-model prepare-task-times-values build-task-times-values-native verify-task-times-values-native test-task-times-values verify-task-times-values-saved

prepare-task-times-values:
	"$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/test_task_times_values.py \
	  --prepare-only --output "$(TASK_TIMES_VALUES_PREPARED_OUTPUT)"

check-task-times-values-stack-model:
	"$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/test_stack_unsigned_core_arithmetic.py \
	  --output "$(TASK_TIMES_VALUES_STACK_CONTROLS_OUTPUT)"

build-task-times-values-native: check-task-times-values-stack-model
	"$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/task_times_values_build_support.py \
	  --core-compiler "$(TASK_TIMES_VALUES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_TIMES_VALUES_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_TIMES_VALUES_NATIVE_OUTPUT)"

verify-task-times-values-native:
	"$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/task_times_values_build_support.py \
	  --verify-only "$(TASK_TIMES_VALUES_NATIVE_REPORT)"

test-task-times-values:
	"$(TASK_TIMES_VALUES_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_TIMES_VALUES_HOST_SECONDS)s" \
	  "$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/test_task_times_values.py \
	  --native-report "$(TASK_TIMES_VALUES_NATIVE_REPORT)" \
	  --output "$(TASK_TIMES_VALUES_HOST_OUTPUT)"

verify-task-times-values-saved:
	"$(TASK_TIMES_VALUES_PYTHON)" -I -S -B tests/test_task_times_values.py \
	  --verify-only "$(TASK_TIMES_VALUES_HOST_REPORT)"

