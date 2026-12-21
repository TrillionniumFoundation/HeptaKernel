# Standalone scalar admission; no default waitid route or task-owner changes.
TASK_WAITID_ADMIT_OUTPUT ?= build/task-waitid-admit-native
TASK_WAITID_ADMIT_TEST_OUTPUT ?= build/task-waitid-admit-host

.PHONY: task-waitid-admit test-native-task-waitid-admit verify-native-task-waitid-admit
task-waitid-admit:
	$(PYTHON) -I -S -B tests/task_waitid_admit_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAITID_ADMIT_OUTPUT)"

test-native-task-waitid-admit: task-waitid-admit
	$(PYTHON) -I -S -B tests/test_task_waitid_admit.py \
	  --native-report "$(TASK_WAITID_ADMIT_OUTPUT)/report.json" \
	  --output "$(TASK_WAITID_ADMIT_TEST_OUTPUT)"

# Read existing native and host receipts; this target creates no new executions.
verify-native-task-waitid-admit:
	$(PYTHON) -I -S -B tests/task_waitid_admit_build_support.py \
	  --verify-only "$(TASK_WAITID_ADMIT_OUTPUT)/report.json"
	$(PYTHON) -I -S -B tests/test_task_waitid_admit.py \
	  --verify-only "$(TASK_WAITID_ADMIT_TEST_OUTPUT)/report.json"
