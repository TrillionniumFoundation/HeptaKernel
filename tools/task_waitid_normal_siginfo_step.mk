# Every target is independent; no build, host call or replay is implicit.
TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON ?= python3.12
TASK_WAITID_NORMAL_SIGINFO_STEP_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAITID_NORMAL_SIGINFO_STEP_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAITID_NORMAL_SIGINFO_STEP_PREPARED_OUTPUT ?= build/task-waitid-normal-siginfo-step-prepared
TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_OUTPUT ?= build/task-waitid-normal-siginfo-step-native
TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_REPORT ?= $(TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_OUTPUT)/report.json
TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_OUTPUT ?= build/task-waitid-normal-siginfo-step-host
TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_REPORT ?= $(TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_OUTPUT)/report.json

.PHONY: check-task-waitid-normal-siginfo-step-source prepare-task-waitid-normal-siginfo-step build-task-waitid-normal-siginfo-step-native verify-task-waitid-normal-siginfo-step-native test-task-waitid-normal-siginfo-step verify-task-waitid-normal-siginfo-step-saved

check-task-waitid-normal-siginfo-step-source:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tools/author_task_waitid_normal_siginfo_step.py \
	  --check src/task_waitid_normal_siginfo_step.hepta

prepare-task-waitid-normal-siginfo-step:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tests/test_task_waitid_normal_siginfo_step.py \
	  --prepare-only --output "$(TASK_WAITID_NORMAL_SIGINFO_STEP_PREPARED_OUTPUT)"

build-task-waitid-normal-siginfo-step-native:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tests/task_waitid_normal_siginfo_step_build_support.py \
	  --core-compiler "$(TASK_WAITID_NORMAL_SIGINFO_STEP_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_WAITID_NORMAL_SIGINFO_STEP_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_OUTPUT)"

verify-task-waitid-normal-siginfo-step-native:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tests/task_waitid_normal_siginfo_step_build_support.py \
	  --verify-only "$(TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_REPORT)"

test-task-waitid-normal-siginfo-step:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tests/test_task_waitid_normal_siginfo_step.py \
	  --native-report "$(TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_REPORT)" \
	  --output "$(TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_OUTPUT)"

verify-task-waitid-normal-siginfo-step-saved:
	"$(TASK_WAITID_NORMAL_SIGINFO_STEP_PYTHON)" -I -S -B tests/test_task_waitid_normal_siginfo_step.py \
	  --verify-only "$(TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_REPORT)"
