# Independent opt-in stages. No existing default or router target is changed.
TASK_RUSAGE_VALUES_PYTHON ?= python3.12
TASK_RUSAGE_VALUES_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_RUSAGE_VALUES_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_RUSAGE_VALUES_PREPARED_OUTPUT ?= build/task-rusage-values-prepared
TASK_RUSAGE_VALUES_NATIVE_OUTPUT ?= build/task-rusage-values-native
TASK_RUSAGE_VALUES_NATIVE_REPORT ?= $(TASK_RUSAGE_VALUES_NATIVE_OUTPUT)/report.json
TASK_RUSAGE_VALUES_STACK_CONTROLS_OUTPUT ?= $(TASK_RUSAGE_VALUES_NATIVE_OUTPUT)-stack-controls
TASK_RUSAGE_VALUES_HOST_OUTPUT ?= build/task-rusage-values-host
TASK_RUSAGE_VALUES_HOST_REPORT ?= $(TASK_RUSAGE_VALUES_HOST_OUTPUT)/report.json
TASK_RUSAGE_VALUES_TIMEOUT ?= timeout
TASK_RUSAGE_VALUES_HOST_SECONDS ?= 3600

.PHONY: check-task-rusage-values-source check-task-rusage-values-stack-model prepare-task-rusage-values build-task-rusage-values-native verify-task-rusage-values-native test-task-rusage-values verify-task-rusage-values-saved

check-task-rusage-values-source:
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tools/author_task_rusage_values.py \
	  --check src/task_rusage_values.hepta

prepare-task-rusage-values:
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/test_task_rusage_values.py \
	  --prepare-only --output "$(TASK_RUSAGE_VALUES_PREPARED_OUTPUT)"

check-task-rusage-values-stack-model:
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/test_stack_unsigned_core_arithmetic.py \
	  --output "$(TASK_RUSAGE_VALUES_STACK_CONTROLS_OUTPUT)"

build-task-rusage-values-native: check-task-rusage-values-stack-model
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/task_rusage_values_build_support.py \
	  --core-compiler "$(TASK_RUSAGE_VALUES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_RUSAGE_VALUES_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_RUSAGE_VALUES_NATIVE_OUTPUT)"

verify-task-rusage-values-native:
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/task_rusage_values_build_support.py \
	  --verify-only "$(TASK_RUSAGE_VALUES_NATIVE_REPORT)"

test-task-rusage-values:
	"$(TASK_RUSAGE_VALUES_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_RUSAGE_VALUES_HOST_SECONDS)s" \
	  "$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/test_task_rusage_values.py \
	  --native-report "$(TASK_RUSAGE_VALUES_NATIVE_REPORT)" \
	  --output "$(TASK_RUSAGE_VALUES_HOST_OUTPUT)"

verify-task-rusage-values-saved:
	"$(TASK_RUSAGE_VALUES_PYTHON)" -I -S -B tests/test_task_rusage_values.py \
	  --verify-only "$(TASK_RUSAGE_VALUES_HOST_REPORT)"

