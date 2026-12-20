PYTHON ?= python3
CORE_COMPILER ?=
DISJOINT_COMPILER_DIR ?=
GETRUSAGE_MAPPED_NATIVE ?= build/task-getrusage-mapped-native
GETRUSAGE_MAPPED_HOST ?= build/task-getrusage-mapped-host

.PHONY: check-getrusage-mapped-source build-getrusage-mapped verify-getrusage-mapped test-getrusage-mapped verify-getrusage-mapped-saved
check-getrusage-mapped-source:
	$(PYTHON) -I -S -B tools/author_task_getrusage_mapped_copyout.py --check src/task_getrusage_mapped_copyout.hepta
	$(PYTHON) -I -S -B tests/task_getrusage_mapped_copyout_oracle.py
build-getrusage-mapped:
	$(PYTHON) -I -S -B tests/task_getrusage_mapped_copyout_build_support.py --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --output "$(GETRUSAGE_MAPPED_NATIVE)"
verify-getrusage-mapped:
	$(PYTHON) -I -S -B tests/task_getrusage_mapped_copyout_build_support.py --verify-only "$(GETRUSAGE_MAPPED_NATIVE)/report.json"
test-getrusage-mapped:
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_copyout.py --native-report "$(GETRUSAGE_MAPPED_NATIVE)/report.json" --output "$(GETRUSAGE_MAPPED_HOST)"
verify-getrusage-mapped-saved:
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_copyout.py --verify-only "$(GETRUSAGE_MAPPED_HOST)/report.json"
