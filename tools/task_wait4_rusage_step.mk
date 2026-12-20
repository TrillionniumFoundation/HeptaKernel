# Explicit ordinary wait4/rusage stages. No implicit bootstrap or default route.
TASK_WAIT4_RUSAGE_STEP_PYTHON ?= python3
TASK_WAIT4_RUSAGE_STEP_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAIT4_RUSAGE_STEP_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAIT4_RUSAGE_STEP_PREPARED_OUTPUT ?= build/task-wait4-rusage-step-prepared
TASK_WAIT4_RUSAGE_STEP_NATIVE_OUTPUT ?= build/task-wait4-rusage-step-native
TASK_WAIT4_RUSAGE_STEP_NATIVE_REPORT ?= $(TASK_WAIT4_RUSAGE_STEP_NATIVE_OUTPUT)/report.json
TASK_WAIT4_RUSAGE_STEP_HOST_OUTPUT ?= build/task-wait4-rusage-step-host
TASK_WAIT4_RUSAGE_STEP_HOST_REPORT ?= $(TASK_WAIT4_RUSAGE_STEP_HOST_OUTPUT)/report.json
.PHONY: check-task-wait4-rusage-step-source prepare-task-wait4-rusage-step build-task-wait4-rusage-step-native verify-task-wait4-rusage-step-native test-task-wait4-rusage-step verify-task-wait4-rusage-step-saved
check-task-wait4-rusage-step-source:
	"$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tools/author_task_wait4_rusage_step.py --check src/task_wait4_rusage_step.hepta
	"$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/task_wait4_rusage_v1_providers.py
prepare-task-wait4-rusage-step:
	"$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/test_task_wait4_rusage_step.py --prepare-only --output "$(TASK_WAIT4_RUSAGE_STEP_PREPARED_OUTPUT)"
build-task-wait4-rusage-step-native:
	timeout 2400 "$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/task_wait4_rusage_step_build_support.py --core-compiler "$(TASK_WAIT4_RUSAGE_STEP_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_WAIT4_RUSAGE_STEP_DISJOINT_COMPILER_DIR)" --output "$(TASK_WAIT4_RUSAGE_STEP_NATIVE_OUTPUT)"
verify-task-wait4-rusage-step-native:
	timeout 600 "$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/task_wait4_rusage_step_build_support.py --verify-only "$(TASK_WAIT4_RUSAGE_STEP_NATIVE_REPORT)"
test-task-wait4-rusage-step:
	timeout 9000 "$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/test_task_wait4_rusage_step.py --native-report "$(TASK_WAIT4_RUSAGE_STEP_NATIVE_REPORT)" --output "$(TASK_WAIT4_RUSAGE_STEP_HOST_OUTPUT)"
verify-task-wait4-rusage-step-saved:
	timeout 1800 "$(TASK_WAIT4_RUSAGE_STEP_PYTHON)" -I -S -B tests/test_task_wait4_rusage_step.py --verify-only "$(TASK_WAIT4_RUSAGE_STEP_HOST_REPORT)"
