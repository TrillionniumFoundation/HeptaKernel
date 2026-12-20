# Independent split-projection qualification. Existing targets and files stay unchanged.
.DEFAULT_GOAL := prepare-task-times-split
TASK_TIMES_SPLIT_PYTHON ?= python3.12
TASK_TIMES_SPLIT_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_TIMES_SPLIT_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_TIMES_SPLIT_PREPARED_OUTPUT ?= build/task-times-split-prepared
TASK_TIMES_SPLIT_NATIVE_OUTPUT ?= build/task-times-split-native
TASK_TIMES_SPLIT_NATIVE_REPORT ?= $(TASK_TIMES_SPLIT_NATIVE_OUTPUT)/report.json
TASK_TIMES_SPLIT_REFERENCE_OUTPUT ?= build/task-times-split-reference-native
TASK_TIMES_SPLIT_REFERENCE_REPORT ?= $(TASK_TIMES_SPLIT_REFERENCE_OUTPUT)/report.json
TASK_TIMES_SPLIT_STACK_CONTROLS_OUTPUT ?= build/task-times-split-stack-controls
TASK_TIMES_SPLIT_HOST_OUTPUT ?= build/task-times-split-host
TASK_TIMES_SPLIT_HOST_REPORT ?= $(TASK_TIMES_SPLIT_HOST_OUTPUT)/report.json
TASK_TIMES_SPLIT_TIMEOUT ?= timeout
TASK_TIMES_SPLIT_HOST_SECONDS ?= 5100

.PHONY: prepare-task-times-split check-task-times-split-stack-model build-task-times-split-reference verify-task-times-split-reference build-task-times-split-native verify-task-times-split-native test-task-times-split verify-task-times-split-saved

prepare-task-times-split:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/test_task_times_split.py \
	  --prepare-only --output "$(TASK_TIMES_SPLIT_PREPARED_OUTPUT)"

check-task-times-split-stack-model:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/test_stack_unsigned_core_arithmetic.py \
	  --output "$(TASK_TIMES_SPLIT_STACK_CONTROLS_OUTPUT)"

build-task-times-split-reference:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/task_times_values_build_support.py \
	  --core-compiler "$(TASK_TIMES_SPLIT_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_TIMES_SPLIT_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_TIMES_SPLIT_REFERENCE_OUTPUT)"

verify-task-times-split-reference:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/task_times_values_build_support.py \
	  --verify-only "$(TASK_TIMES_SPLIT_REFERENCE_REPORT)"

build-task-times-split-native: check-task-times-split-stack-model
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/task_times_split_build_support.py \
	  --core-compiler "$(TASK_TIMES_SPLIT_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_TIMES_SPLIT_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_TIMES_SPLIT_NATIVE_OUTPUT)"

verify-task-times-split-native:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/task_times_split_build_support.py \
	  --verify-only "$(TASK_TIMES_SPLIT_NATIVE_REPORT)"

test-task-times-split:
	"$(TASK_TIMES_SPLIT_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_TIMES_SPLIT_HOST_SECONDS)s" \
	  "$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/test_task_times_split.py \
	  --native-report "$(TASK_TIMES_SPLIT_NATIVE_REPORT)" \
	  --reference-native-report "$(TASK_TIMES_SPLIT_REFERENCE_REPORT)" \
	  --output "$(TASK_TIMES_SPLIT_HOST_OUTPUT)"

verify-task-times-split-saved:
	"$(TASK_TIMES_SPLIT_PYTHON)" -I -S -B tests/test_task_times_split.py \
	  --verify-only "$(TASK_TIMES_SPLIT_HOST_REPORT)"
