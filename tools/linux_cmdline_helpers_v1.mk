# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_cmdline_helpers_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CMDLINE_HELPERS_OUTPUT ?= build/native-linux-cmdline-helpers-v1
CMDLINE_HELPERS_AUTHOR_REPORT ?= build/native-linux-cmdline-helpers-v1-author.json
CMDLINE_HELPERS_BUILD_OUTPUT ?= build/native-linux-cmdline-helpers-v1-build
CMDLINE_HELPERS_BUILD_REPORT ?=
CMDLINE_HELPERS_SAVED_REPORT ?= $(CMDLINE_HELPERS_OUTPUT)/report.json
CMDLINE_HELPERS_REPLAY_OUTPUT ?= build/native-linux-cmdline-helpers-v1-replay

.PHONY: build-native-linux-cmdline-helpers-v1 check-native-linux-cmdline-helpers-v1 native-linux-cmdline-helpers-v1 verify-native-linux-cmdline-helpers-v1

build-native-linux-cmdline-helpers-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_helpers_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(CMDLINE_HELPERS_BUILD_OUTPUT)"

check-native-linux-cmdline-helpers-v1:
	$(PYTHON) -I -S -B tools/author_linux_cmdline_helpers_v1.py --check --report "$(CMDLINE_HELPERS_AUTHOR_REPORT)"

native-linux-cmdline-helpers-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(CMDLINE_HELPERS_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_helpers_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(CMDLINE_HELPERS_BUILD_REPORT)" --output "$(CMDLINE_HELPERS_OUTPUT)"

verify-native-linux-cmdline-helpers-v1:
	$(PYTHON) -I -S -B tests/replay_linux_cmdline_helpers_v1.py --report "$(CMDLINE_HELPERS_SAVED_REPORT)" --output "$(CMDLINE_HELPERS_REPLAY_OUTPUT)"
