# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_cmdline_options_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CMDLINE_OPTIONS_OUTPUT ?= build/native-linux-cmdline-options-v1
CMDLINE_OPTIONS_AUTHOR_REPORT ?= build/native-linux-cmdline-options-v1-author.json
CMDLINE_OPTIONS_BUILD_OUTPUT ?= build/native-linux-cmdline-options-v1-build
CMDLINE_OPTIONS_BUILD_REPORT ?=
CMDLINE_OPTIONS_SAVED_REPORT ?= $(CMDLINE_OPTIONS_OUTPUT)/report.json
CMDLINE_OPTIONS_REPLAY_OUTPUT ?= build/native-linux-cmdline-options-v1-replay

.PHONY: build-native-linux-cmdline-options-v1 check-native-linux-cmdline-options-v1 native-linux-cmdline-options-v1 verify-native-linux-cmdline-options-v1

build-native-linux-cmdline-options-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_options_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(CMDLINE_OPTIONS_BUILD_OUTPUT)"

check-native-linux-cmdline-options-v1:
	$(PYTHON) -I -S -B tools/author_linux_cmdline_options_v1.py --check --report "$(CMDLINE_OPTIONS_AUTHOR_REPORT)"

native-linux-cmdline-options-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(CMDLINE_OPTIONS_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_options_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(CMDLINE_OPTIONS_BUILD_REPORT)" --output "$(CMDLINE_OPTIONS_OUTPUT)"

verify-native-linux-cmdline-options-v1:
	$(PYTHON) -I -S -B tests/replay_linux_cmdline_options_v1.py --report "$(CMDLINE_OPTIONS_SAVED_REPORT)" --output "$(CMDLINE_OPTIONS_REPLAY_OUTPUT)"
