PYTHON ?= python3
CORE_COMPILER ?=
DISJOINT_COMPILER_DIR ?=
GETRUSAGE_CACHED_ROOT ?= build/getrusage-cached-v1

.PHONY: cached-source cached-native-mapped cached-host-mapped cached-linux-mapped cached-native-frame cached-host-frame cached-linux-frame cached-replay cached-all

cached-source:
	$(PYTHON) -I -S -B tools/author_getrusage_cached_observers_v1.py --check
	$(PYTHON) -I -S -B tools/author_task_getrusage_mapped_copyout.py --check src/task_getrusage_mapped_copyout.hepta
	$(PYTHON) -I -S -B tools/author_task_getrusage_frame.py --check src/task_getrusage_frame.hepta

cached-native-mapped:
	$(PYTHON) -I -S -B tests/task_getrusage_mapped_copyout_build_support_cached_v1.py --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --output "$(GETRUSAGE_CACHED_ROOT)/mapped-native"

cached-host-mapped:
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_copyout_cached_v1.py --native-report "$(GETRUSAGE_CACHED_ROOT)/mapped-native/report.json" --output "$(GETRUSAGE_CACHED_ROOT)/mapped-host"

cached-linux-mapped:
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_linux_reference_cached_v1.py --native-report "$(GETRUSAGE_CACHED_ROOT)/mapped-native/report.json" --output "$(GETRUSAGE_CACHED_ROOT)/mapped-linux"

cached-native-frame:
	$(PYTHON) -I -S -B tests/task_getrusage_frame_build_support_cached_v1.py --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --output "$(GETRUSAGE_CACHED_ROOT)/frame-native"

cached-host-frame:
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame_cached_v1.py --native-report "$(GETRUSAGE_CACHED_ROOT)/frame-native/report.json" --output "$(GETRUSAGE_CACHED_ROOT)/frame-host"

cached-linux-frame:
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame_linux_reference_cached_v1.py --native-report "$(GETRUSAGE_CACHED_ROOT)/frame-native/report.json" --reference-report "$(GETRUSAGE_CACHED_ROOT)/mapped-linux/report.json" --output "$(GETRUSAGE_CACHED_ROOT)/frame-linux"

cached-replay:
	$(PYTHON) -I -S -B tests/task_getrusage_mapped_copyout_build_support_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/mapped-native/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_copyout_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/mapped-host/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_mapped_linux_reference_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/mapped-linux/report.json"
	$(PYTHON) -I -S -B tests/task_getrusage_frame_build_support_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/frame-native/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/frame-host/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_frame_linux_reference_cached_v1.py --verify-only "$(GETRUSAGE_CACHED_ROOT)/frame-linux/report.json"

cached-all:
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-source
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-native-mapped cached-native-frame
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-host-mapped cached-host-frame
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-linux-mapped
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-linux-frame
	$(MAKE) -f tools/task_getrusage_cached_v1.mk cached-replay
