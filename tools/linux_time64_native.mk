TIME64_NATIVE_PYTHON ?= python3
TIME64_NATIVE_WORK ?= $(abspath ../heptakernel-time64-work)
TIME64_NATIVE_COMPONENT ?= values
TIME64_NATIVE_CORE_COMPILER ?= $(TIME64_NATIVE_WORK)/restored-tools/qualified-tools/core/native-compiler-rebuilt-2
TIME64_NATIVE_DISJOINT_DIR ?= $(TIME64_NATIVE_WORK)/restored-tools/qualified-tools/disjoint

.PHONY: check-linux-time64-native-controls restore-linux-time64-native-tools test-linux-time64-values-source build-linux-time64-native run-linux-time64-native verify-linux-time64-native

check-linux-time64-native-controls:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_time64_native.py

restore-linux-time64-native-tools:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(TIME64_NATIVE_WORK)/restored-tools"

test-linux-time64-values-source:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_time64_values_v1_models.py
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_author_linux_time64_values_v1.py --output "$(TIME64_NATIVE_WORK)/values-source"

build-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py build --component "$(TIME64_NATIVE_COMPONENT)" --core-compiler "$(TIME64_NATIVE_CORE_COMPILER)" --disjoint-compiler-dir "$(TIME64_NATIVE_DISJOINT_DIR)" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-build"

run-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py run --build-report "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-build/report.json" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-host"

verify-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py verify --report "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-host/report.json" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-replay"
