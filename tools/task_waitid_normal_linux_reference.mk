# Each target is independent; saved verification never launches the reference.
PYTHON ?= python3
TASK_WAITID_NORMAL_LINUX_CC ?= gcc
TASK_WAITID_NORMAL_LINUX_SOURCE_ROOT ?= .toolchain/linux-waitid-primary
TASK_WAITID_NORMAL_LINUX_COMPONENT_ROOT ?= $(CURDIR)
TASK_WAITID_NORMAL_LINUX_NATIVE_REPORT ?= build/task-waitid-normal-step-native/report.json
TASK_WAITID_NORMAL_LINUX_REFERENCE_OUTPUT ?= build/task-waitid-normal-linux-observations
TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT ?= $(TASK_WAITID_NORMAL_LINUX_REFERENCE_OUTPUT)/report.json
TASK_WAITID_NORMAL_LINUX_PREPARED_OUTPUT ?= build/task-waitid-normal-linux-prepared
TASK_WAITID_NORMAL_LINUX_COMPARISON_OUTPUT ?= build/task-waitid-normal-linux-comparison
TASK_WAITID_NORMAL_LINUX_COMPARISON_REPORT ?= $(TASK_WAITID_NORMAL_LINUX_COMPARISON_OUTPUT)/report.json

.PHONY: record-task-waitid-normal-linux prepare-task-waitid-normal-linux-reference test-task-waitid-normal-linux-reference verify-task-waitid-normal-linux-saved verify-task-waitid-normal-linux-reference-saved

record-task-waitid-normal-linux:
	$(PYTHON) -I -S -B tests/linux_waitid_normal_reference.py \
	  --linux-source-root "$(TASK_WAITID_NORMAL_LINUX_SOURCE_ROOT)" \
	  --cc "$(TASK_WAITID_NORMAL_LINUX_CC)" \
	  --output "$(TASK_WAITID_NORMAL_LINUX_REFERENCE_OUTPUT)"

prepare-task-waitid-normal-linux-reference:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_linux_reference.py \
	  --component-source-root "$(TASK_WAITID_NORMAL_LINUX_COMPONENT_ROOT)" \
	  --linux-reference-report "$(TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT)" \
	  --prepare-only --output "$(TASK_WAITID_NORMAL_LINUX_PREPARED_OUTPUT)"

test-task-waitid-normal-linux-reference:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_linux_reference.py \
	  --component-source-root "$(TASK_WAITID_NORMAL_LINUX_COMPONENT_ROOT)" \
	  --native-report "$(TASK_WAITID_NORMAL_LINUX_NATIVE_REPORT)" \
	  --linux-reference-report "$(TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT)" \
	  --output "$(TASK_WAITID_NORMAL_LINUX_COMPARISON_OUTPUT)"

verify-task-waitid-normal-linux-saved:
	$(PYTHON) -I -S -B tests/linux_waitid_normal_reference.py \
	  --verify-only "$(TASK_WAITID_NORMAL_LINUX_REFERENCE_REPORT)"

verify-task-waitid-normal-linux-reference-saved:
	$(PYTHON) -I -S -B tests/test_task_waitid_normal_linux_reference.py \
	  --verify-only "$(TASK_WAITID_NORMAL_LINUX_COMPARISON_REPORT)"
