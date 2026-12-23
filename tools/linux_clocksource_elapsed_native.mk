# Ordinary three-object clocksource elapsed CI. Invoke from the repository root.
.DEFAULT_GOAL := qualify-linux-clocksource-elapsed-native
TIME64_NATIVE_WORK ?= $(abspath ../heptakernel-clocksource-elapsed-work)
include tools/linux_time64_native.mk

.PHONY: check-linux-clocksource-elapsed-source build-linux-clocksource-elapsed-native
.PHONY: run-linux-clocksource-elapsed-native verify-linux-clocksource-elapsed-native
.PHONY: qualify-linux-clocksource-elapsed-native restore-linux-clocksource-elapsed-tools

check-linux-clocksource-elapsed-source:
	$(call time64_alias_logged,elapsed-source-controls,tools/run_linux_clocksource_elapsed_ci_checks.py --suite source --output "$(TIME64_NATIVE_WORK)/elapsed-source-controls")
	$(call time64_alias_logged,elapsed-native-support-controls,tools/run_linux_clocksource_elapsed_ci_checks.py --suite native-support --output "$(TIME64_NATIVE_WORK)/elapsed-native-support-controls")

restore-linux-clocksource-elapsed-tools:
	$(call time64_alias_logged,elapsed-restore-tools,tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(TIME64_NATIVE_WORK)/restored-tools")

build-linux-clocksource-elapsed-native:
	$(call time64_alias_logged,elapsed-build,tests/linux_clocksource_elapsed_v1_build_support.py build --core-compiler "$(TIME64_NATIVE_CORE_COMPILER)" --disjoint-compiler-dir "$(TIME64_NATIVE_DISJOINT_DIR)" --output "$(TIME64_NATIVE_WORK)/elapsed-build")

run-linux-clocksource-elapsed-native:
	$(call time64_alias_logged,elapsed-host,tests/linux_clocksource_elapsed_v1_native.py run --build-report "$(TIME64_NATIVE_WORK)/elapsed-build/report.json" --output "$(TIME64_NATIVE_WORK)/elapsed-host")

verify-linux-clocksource-elapsed-native:
	$(call time64_alias_logged,elapsed-saved,tests/linux_clocksource_elapsed_v1_native.py verify --report "$(TIME64_NATIVE_WORK)/elapsed-host/report.json" --output "$(TIME64_NATIVE_WORK)/elapsed-replay")

# The recursive recipe preserves phase order even when the caller supplies -j.
qualify-linux-clocksource-elapsed-native:
	$(MAKE) -f tools/linux_clocksource_elapsed_native.mk check-linux-clocksource-elapsed-source
	$(MAKE) -f tools/linux_clocksource_elapsed_native.mk restore-linux-clocksource-elapsed-tools
	$(MAKE) -f tools/linux_clocksource_elapsed_native.mk build-linux-clocksource-elapsed-native
	$(MAKE) -f tools/linux_clocksource_elapsed_native.mk run-linux-clocksource-elapsed-native
	$(MAKE) -f tools/linux_clocksource_elapsed_native.mk verify-linux-clocksource-elapsed-native
