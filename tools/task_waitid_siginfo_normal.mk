# Every target is independent; no build, host call or replay is implicit.
TASK_WAITID_SIGINFO_NORMAL_PYTHON ?= python3.12
TASK_WAITID_SIGINFO_NORMAL_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_WAITID_SIGINFO_NORMAL_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_WAITID_SIGINFO_NORMAL_PREPARED_OUTPUT ?= build/task-waitid-siginfo-normal-prepared
TASK_WAITID_SIGINFO_NORMAL_NATIVE_OUTPUT ?= build/task-waitid-siginfo-normal-native
TASK_WAITID_SIGINFO_NORMAL_NATIVE_REPORT ?= $(TASK_WAITID_SIGINFO_NORMAL_NATIVE_OUTPUT)/report.json
TASK_WAITID_SIGINFO_NORMAL_HOST_OUTPUT ?= build/task-waitid-siginfo-normal-host
TASK_WAITID_SIGINFO_NORMAL_HOST_REPORT ?= $(TASK_WAITID_SIGINFO_NORMAL_HOST_OUTPUT)/report.json

.PHONY: check-task-waitid-siginfo-normal-source prepare-task-waitid-siginfo-normal build-task-waitid-siginfo-normal-native verify-task-waitid-siginfo-normal-native test-task-waitid-siginfo-normal verify-task-waitid-siginfo-normal-saved

check-task-waitid-siginfo-normal-source:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tools/author_task_waitid_siginfo_normal.py \
	  --check src/task_waitid_siginfo_normal.hepta

prepare-task-waitid-siginfo-normal:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tests/test_task_waitid_siginfo_normal.py \
	  --prepare-only --output "$(TASK_WAITID_SIGINFO_NORMAL_PREPARED_OUTPUT)"

build-task-waitid-siginfo-normal-native:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tests/task_waitid_siginfo_normal_build_support.py \
	  --core-compiler "$(TASK_WAITID_SIGINFO_NORMAL_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_WAITID_SIGINFO_NORMAL_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAITID_SIGINFO_NORMAL_NATIVE_OUTPUT)"

verify-task-waitid-siginfo-normal-native:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tests/task_waitid_siginfo_normal_build_support.py \
	  --verify-only "$(TASK_WAITID_SIGINFO_NORMAL_NATIVE_REPORT)"

test-task-waitid-siginfo-normal:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tests/test_task_waitid_siginfo_normal.py \
	  --native-report "$(TASK_WAITID_SIGINFO_NORMAL_NATIVE_REPORT)" \
	  --output "$(TASK_WAITID_SIGINFO_NORMAL_HOST_OUTPUT)"

verify-task-waitid-siginfo-normal-saved:
	"$(TASK_WAITID_SIGINFO_NORMAL_PYTHON)" -I -S -B tests/test_task_waitid_siginfo_normal.py \
	  --verify-only "$(TASK_WAITID_SIGINFO_NORMAL_HOST_REPORT)"
