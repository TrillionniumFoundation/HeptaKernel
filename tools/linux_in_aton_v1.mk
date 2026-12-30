# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_in_aton_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
IN_ATON_OUTPUT ?= build/native-linux-in-aton-v1
IN_ATON_BUILD_OUTPUT ?= build/native-linux-in-aton-v1-build
IN_ATON_BUILD_REPORT ?=
IN_ATON_SAVED_REPORT ?= $(IN_ATON_OUTPUT)/report.json
IN_ATON_REPLAY_OUTPUT ?= build/native-linux-in-aton-v1-replay

.PHONY: build-native-linux-in-aton-v1 native-linux-in-aton-v1 verify-native-linux-in-aton-v1

build-native-linux-in-aton-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_in_aton_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(IN_ATON_BUILD_OUTPUT)"

native-linux-in-aton-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(IN_ATON_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_in_aton_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(IN_ATON_BUILD_REPORT)" --output "$(IN_ATON_OUTPUT)"

verify-native-linux-in-aton-v1:
	$(PYTHON) -I -S -B tests/replay_linux_in_aton_v1.py --report "$(IN_ATON_SAVED_REPORT)" --output "$(IN_ATON_REPLAY_OUTPUT)"
