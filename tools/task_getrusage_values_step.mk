PYTHON ?= python3
CORE_COMPILER ?=
DISJOINT_COMPILER_DIR ?=
GETRUSAGE_NATIVE ?= build/task-getrusage-values-native
GETRUSAGE_HOST ?= build/task-getrusage-values-host

.PHONY: check-getrusage-values-source build-getrusage-values verify-getrusage-values test-getrusage-values verify-getrusage-values-saved
check-getrusage-values-source:
	$(PYTHON) -I -S -B tools/author_task_getrusage_values_step.py --check src/task_getrusage_values_step.hepta
	$(PYTHON) -I -S -B tests/task_getrusage_values_step_oracle.py
build-getrusage-values:
	$(PYTHON) -I -S -B tests/task_getrusage_values_step_build_support.py --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --output "$(GETRUSAGE_NATIVE)"
verify-getrusage-values:
	$(PYTHON) -I -S -B tests/task_getrusage_values_step_build_support.py --verify-only "$(GETRUSAGE_NATIVE)/report.json"
test-getrusage-values:
	$(PYTHON) -I -S -B tests/test_task_getrusage_values_step.py --native-report "$(GETRUSAGE_NATIVE)/report.json" --output "$(GETRUSAGE_HOST)"
verify-getrusage-values-saved:
	$(PYTHON) -I -S -B tests/test_task_getrusage_values_step.py --verify-only "$(GETRUSAGE_HOST)/report.json"
