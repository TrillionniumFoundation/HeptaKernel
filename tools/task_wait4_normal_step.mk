# Every target is independent; no build, host call or saved replay is implicit.
TASK_WAIT4_NORMAL_STEP_PYTHON ?= python3.12
TASK_WAIT4_NORMAL_STEP_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAIT4_NORMAL_STEP_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAIT4_NORMAL_STEP_PREPARED_OUTPUT ?= build/task-wait4-normal-step-prepared
TASK_WAIT4_NORMAL_STEP_NATIVE_OUTPUT ?= build/task-wait4-normal-step-native
TASK_WAIT4_NORMAL_STEP_NATIVE_REPORT ?= $(TASK_WAIT4_NORMAL_STEP_NATIVE_OUTPUT)/report.json
TASK_WAIT4_NORMAL_STEP_HOST_OUTPUT ?= build/task-wait4-normal-step-host
TASK_WAIT4_NORMAL_STEP_HOST_REPORT ?= $(TASK_WAIT4_NORMAL_STEP_HOST_OUTPUT)/report.json

.PHONY: check-task-wait4-normal-step-source prepare-task-wait4-normal-step build-task-wait4-normal-step-native verify-task-wait4-normal-step-native test-task-wait4-normal-step verify-task-wait4-normal-step-saved

check-task-wait4-normal-step-source:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tools/author_task_wait4_normal_step.py \
	  --check src/task_wait4_normal_step.hepta

prepare-task-wait4-normal-step:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tests/test_task_wait4_normal_step.py \
	  --prepare-only --output "$(TASK_WAIT4_NORMAL_STEP_PREPARED_OUTPUT)"

build-task-wait4-normal-step-native:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tests/task_wait4_normal_step_build_support.py \
	  --core-compiler "$(TASK_WAIT4_NORMAL_STEP_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_WAIT4_NORMAL_STEP_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAIT4_NORMAL_STEP_NATIVE_OUTPUT)"

verify-task-wait4-normal-step-native:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tests/task_wait4_normal_step_build_support.py \
	  --verify-only "$(TASK_WAIT4_NORMAL_STEP_NATIVE_REPORT)"

test-task-wait4-normal-step:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tests/test_task_wait4_normal_step.py \
	  --native-report "$(TASK_WAIT4_NORMAL_STEP_NATIVE_REPORT)" \
	  --output "$(TASK_WAIT4_NORMAL_STEP_HOST_OUTPUT)"

verify-task-wait4-normal-step-saved:
	"$(TASK_WAIT4_NORMAL_STEP_PYTHON)" -I -S -B tests/test_task_wait4_normal_step.py \
	  --verify-only "$(TASK_WAIT4_NORMAL_STEP_HOST_REPORT)"
