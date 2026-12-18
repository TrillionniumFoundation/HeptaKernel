# Ordinary scalar admission only. These targets never install a waitid route.
TASK_WAITID_ADMIT_PREPARED_OUTPUT ?= build/task-waitid-admit-prepared
TASK_WAITID_ADMIT_NATIVE_OUTPUT ?= build/task-waitid-admit-native
TASK_WAITID_ADMIT_HOST_OUTPUT ?= build/task-waitid-admit-host

# The four stages are intentionally independent: saved replay does not rebuild
# or execute the component again. Build and host stages require fresh outputs.
.PHONY: prepare-task-waitid-admit native-task-waitid-admit test-native-task-waitid-admit verify-native-task-waitid-admit

prepare-task-waitid-admit:
	$(PYTHON) -I -S -B tests/test_task_waitid_admit.py --prepare-only \
	  --output "$(TASK_WAITID_ADMIT_PREPARED_OUTPUT)"

native-task-waitid-admit:
	$(PYTHON) -I -S -B tests/task_waitid_admit_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_WAITID_ADMIT_NATIVE_OUTPUT)"

test-native-task-waitid-admit:
	$(PYTHON) -I -S -B tests/test_task_waitid_admit.py \
	  --native-report "$(TASK_WAITID_ADMIT_NATIVE_OUTPUT)/report.json" \
	  --output "$(TASK_WAITID_ADMIT_HOST_OUTPUT)"

verify-native-task-waitid-admit:
	$(PYTHON) -I -S -B tests/task_waitid_admit_build_support.py \
	  --verify-only "$(TASK_WAITID_ADMIT_NATIVE_OUTPUT)/report.json"
	$(PYTHON) -I -S -B tests/test_task_waitid_admit.py \
	  --verify-only "$(TASK_WAITID_ADMIT_HOST_OUTPUT)/report.json"
