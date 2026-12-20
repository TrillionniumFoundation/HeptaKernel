PYTHON ?= python3
CORE_COMPILER ?=
DISJOINT_COMPILER_DIR ?=
GETRUSAGE_FRAME_NATIVE ?= build/task-getrusage-frame-native
GETRUSAGE_FRAME_HOST ?= build/task-getrusage-frame-host

.PHONY: check-getrusage-frame-source build-getrusage-frame verify-getrusage-frame test-getrusage-frame verify-getrusage-frame-saved
check-getrusage-frame-source:
	$(PYTHON) -I -S -B tools/author_task_getrusage_frame.py --check src/task_getrusage_frame.hepta
	$(PYTHON) -I -S -B tests/task_getrusage_frame_oracle.py
build-getrusage-frame:
	$(PYTHON) -I -S -B tests/task_getrusage_frame_build_support.py --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --output "$(GETRUSAGE_FRAME_NATIVE)"
verify-getrusage-frame:
	$(PYTHON) -I -S -B tests/task_getrusage_frame_build_support.py --verify-only "$(GETRUSAGE_FRAME_NATIVE)/report.json"
test-getrusage-frame:
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame.py --native-report "$(GETRUSAGE_FRAME_NATIVE)/report.json" --output "$(GETRUSAGE_FRAME_HOST)"
verify-getrusage-frame-saved:
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame.py --verify-only "$(GETRUSAGE_FRAME_HOST)/report.json"
