PYTHON ?= python3
CORE_COMPILER ?=
VIEWS_COMPILER_DIR ?=
DISJOINT_COMPILER_DIR ?=
USER_VIEWS_COMPILER_DIR ?=
KERNEL_COMPILER_DIR ?=
GETRUSAGE_OWNED_ROOT ?= build/getrusage-owned-v1

OWNED_COMPILER_ARGS = --core-compiler "$(CORE_COMPILER)" --views-compiler-dir "$(VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --user-views-compiler-dir "$(USER_VIEWS_COMPILER_DIR)" --kernel-compiler-dir "$(KERNEL_COMPILER_DIR)"

.PHONY: owned-source owned-native-copyout owned-native-frame owned-host-copyout owned-host-frame owned-replay owned-all

owned-source:
	$(PYTHON) -I -S -B tools/author_task_getrusage_owned_copyout.py --check
	$(PYTHON) -I -S -B tools/author_task_getrusage_owned_frame.py --check
	$(PYTHON) -I -S -B tools/check_task_getrusage_owned_ci_v1.py --receipt "$(GETRUSAGE_OWNED_ROOT)/source-commit.json"

owned-native-copyout:
	$(PYTHON) -I -S -B tests/task_getrusage_owned_copyout_build_support.py $(OWNED_COMPILER_ARGS) --output "$(GETRUSAGE_OWNED_ROOT)/owned-native"

owned-native-frame:
	$(PYTHON) -I -S -B tests/task_getrusage_owned_frame_build_support.py $(OWNED_COMPILER_ARGS) --output "$(GETRUSAGE_OWNED_ROOT)/frame-native"

owned-host-copyout:
	$(PYTHON) -I -S -B tests/test_task_getrusage_owned_copyout.py --native-report "$(GETRUSAGE_OWNED_ROOT)/owned-native/report.json" --output "$(GETRUSAGE_OWNED_ROOT)/owned-host"

owned-host-frame:
	$(PYTHON) -I -S -B tests/test_task_getrusage_owned_frame.py --native-report "$(GETRUSAGE_OWNED_ROOT)/frame-native/report.json" --output "$(GETRUSAGE_OWNED_ROOT)/frame-host"

owned-replay:
	$(PYTHON) -I -S -B tests/task_getrusage_owned_copyout_build_support.py --verify-only "$(GETRUSAGE_OWNED_ROOT)/owned-native/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_owned_copyout.py --verify-only "$(GETRUSAGE_OWNED_ROOT)/owned-host/report.json"
	$(PYTHON) -I -S -B tests/task_getrusage_owned_frame_build_support.py --verify-only "$(GETRUSAGE_OWNED_ROOT)/frame-native/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_owned_frame.py --verify-only "$(GETRUSAGE_OWNED_ROOT)/frame-host/report.json"
	$(PYTHON) -I -S -B tools/check_task_getrusage_owned_ci_v1.py --reports-root "$(GETRUSAGE_OWNED_ROOT)"

owned-all:
	$(MAKE) -f tools/task_getrusage_owned_v1.mk owned-source
	$(MAKE) -j2 -f tools/task_getrusage_owned_v1.mk owned-native-copyout owned-native-frame
	$(MAKE) -j2 -f tools/task_getrusage_owned_v1.mk owned-host-copyout owned-host-frame
	$(MAKE) -f tools/task_getrusage_owned_v1.mk owned-replay
