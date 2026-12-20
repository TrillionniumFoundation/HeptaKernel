# Ordinary owned-buffer waitid step; each phase is an independent invocation.
# Builders require fresh output directories. Saved replay adds no native entries.
PYTHON ?= python3
TASK_WAITID_NORMAL_STEP_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAITID_NORMAL_STEP_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAITID_NORMAL_STEP_PREPARED_OUTPUT ?= build/task-waitid-normal-step-prepared
TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT ?= build/task-waitid-normal-step-native
TASK_WAITID_NORMAL_STEP_NATIVE_REPORT ?= $(TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT)/report.json
TASK_WAITID_NORMAL_STEP_HOST_OUTPUT ?= build/task-waitid-normal-step-host
TASK_WAITID_NORMAL_STEP_SAVED_REPORT ?= $(TASK_WAITID_NORMAL_STEP_HOST_OUTPUT)/report.json

.PHONY: prepare-task-waitid-normal-step build-task-waitid-normal-step-native test-task-waitid-normal-step-host verify-task-waitid-normal-step-saved

prepare-task-waitid-normal-step:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_step.py \
	  --prepare-only --output "$(TASK_WAITID_NORMAL_STEP_PREPARED_OUTPUT)"

build-task-waitid-normal-step-native:
	$(PYTHON) -I -S -B tests/task_waitid_normal_step_build_support.py \
	  --core-compiler "$(TASK_WAITID_NORMAL_STEP_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_WAITID_NORMAL_STEP_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAITID_NORMAL_STEP_NATIVE_OUTPUT)"

test-task-waitid-normal-step-host:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_step.py \
	  --native-report "$(TASK_WAITID_NORMAL_STEP_NATIVE_REPORT)" \
	  --output "$(TASK_WAITID_NORMAL_STEP_HOST_OUTPUT)"

verify-task-waitid-normal-step-saved:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_step.py \
	  --verify-only "$(TASK_WAITID_NORMAL_STEP_SAVED_REPORT)"
