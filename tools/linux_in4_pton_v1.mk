# SPDX-License-Identifier: GPL-2.0-only
# Run from repository root; correct build is explicitly reused by the campaign.
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
IN4_PTON_BUILD_OUTPUT ?= build/native-linux-in4-pton-v1-build
IN4_PTON_BUILD_REPORT ?=
IN4_PTON_OUTPUT ?= build/native-linux-in4-pton-v1
IN4_PTON_SAVED_REPORT ?= $(IN4_PTON_OUTPUT)/report.json
IN4_PTON_REPLAY_OUTPUT ?= build/native-linux-in4-pton-v1-replay

.PHONY: build-native-linux-in4-pton-v1 native-linux-in4-pton-v1 verify-native-linux-in4-pton-v1
build-native-linux-in4-pton-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_in4_pton_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(IN4_PTON_BUILD_OUTPUT)"

native-linux-in4-pton-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(IN4_PTON_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_in4_pton_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(IN4_PTON_BUILD_REPORT)" --output "$(IN4_PTON_OUTPUT)"

verify-native-linux-in4-pton-v1:
	$(PYTHON) -I -S -B tests/replay_linux_in4_pton_v1.py --report "$(IN4_PTON_SAVED_REPORT)" --output "$(IN4_PTON_REPLAY_OUTPUT)"
