# Independent opt-in stages. No existing default or router target is changed.
TASK_CPUTIME_VALUES_PYTHON ?= python3.12
TASK_CPUTIME_VALUES_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_CPUTIME_VALUES_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_CPUTIME_VALUES_PREPARED_OUTPUT ?= build/task-cputime-values-prepared
TASK_CPUTIME_VALUES_NATIVE_OUTPUT ?= build/task-cputime-values-native
TASK_CPUTIME_VALUES_NATIVE_REPORT ?= $(TASK_CPUTIME_VALUES_NATIVE_OUTPUT)/report.json
TASK_CPUTIME_VALUES_STACK_CONTROLS_OUTPUT ?= $(TASK_CPUTIME_VALUES_NATIVE_OUTPUT)-stack-controls
TASK_CPUTIME_VALUES_HOST_OUTPUT ?= build/task-cputime-values-host
TASK_CPUTIME_VALUES_HOST_REPORT ?= $(TASK_CPUTIME_VALUES_HOST_OUTPUT)/report.json
TASK_CPUTIME_VALUES_TIMEOUT ?= timeout
TASK_CPUTIME_VALUES_HOST_SECONDS ?= 3600

.PHONY: check-task-cputime-values-source check-task-cputime-values-stack-model prepare-task-cputime-values build-task-cputime-values-native verify-task-cputime-values-native test-task-cputime-values verify-task-cputime-values-saved

check-task-cputime-values-source:
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tools/author_task_cputime_values.py \
	  --check src/task_cputime_values.hepta

prepare-task-cputime-values:
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/test_task_cputime_values.py \
	  --prepare-only --output "$(TASK_CPUTIME_VALUES_PREPARED_OUTPUT)"

check-task-cputime-values-stack-model:
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/test_stack_unsigned_core_arithmetic.py \
	  --output "$(TASK_CPUTIME_VALUES_STACK_CONTROLS_OUTPUT)"

build-task-cputime-values-native: check-task-cputime-values-stack-model
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/task_cputime_values_build_support.py \
	  --core-compiler "$(TASK_CPUTIME_VALUES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_CPUTIME_VALUES_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_CPUTIME_VALUES_NATIVE_OUTPUT)"

verify-task-cputime-values-native:
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/task_cputime_values_build_support.py \
	  --verify-only "$(TASK_CPUTIME_VALUES_NATIVE_REPORT)"

test-task-cputime-values:
	"$(TASK_CPUTIME_VALUES_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_CPUTIME_VALUES_HOST_SECONDS)s" \
	  "$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/test_task_cputime_values.py \
	  --native-report "$(TASK_CPUTIME_VALUES_NATIVE_REPORT)" \
	  --output "$(TASK_CPUTIME_VALUES_HOST_OUTPUT)"

verify-task-cputime-values-saved:
	"$(TASK_CPUTIME_VALUES_PYTHON)" -I -S -B tests/test_task_cputime_values.py \
	  --verify-only "$(TASK_CPUTIME_VALUES_HOST_REPORT)"

