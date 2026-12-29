# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_cmdline_scalar_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CMDLINE_SCALAR_OUTPUT ?= build/native-linux-cmdline-scalar-v1
CMDLINE_SCALAR_AUTHOR_REPORT ?= build/native-linux-cmdline-scalar-v1-author.json
CMDLINE_SCALAR_BUILD_OUTPUT ?= build/native-linux-cmdline-scalar-v1-build
CMDLINE_SCALAR_BUILD_REPORT ?=
CMDLINE_SCALAR_SAVED_REPORT ?= $(CMDLINE_SCALAR_OUTPUT)/report.json
CMDLINE_SCALAR_REPLAY_OUTPUT ?= build/native-linux-cmdline-scalar-v1-replay

.PHONY: build-native-linux-cmdline-scalar-v1 check-native-linux-cmdline-scalar-v1 native-linux-cmdline-scalar-v1 verify-native-linux-cmdline-scalar-v1

build-native-linux-cmdline-scalar-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_scalar_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(CMDLINE_SCALAR_BUILD_OUTPUT)"

check-native-linux-cmdline-scalar-v1:
	$(PYTHON) -I -S -B tools/author_linux_cmdline_scalar_v1.py --check --report "$(CMDLINE_SCALAR_AUTHOR_REPORT)"

native-linux-cmdline-scalar-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(CMDLINE_SCALAR_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_cmdline_scalar_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(CMDLINE_SCALAR_BUILD_REPORT)" --output "$(CMDLINE_SCALAR_OUTPUT)"

verify-native-linux-cmdline-scalar-v1:
	$(PYTHON) -I -S -B tests/replay_linux_cmdline_scalar_v1.py --report "$(CMDLINE_SCALAR_SAVED_REPORT)" --output "$(CMDLINE_SCALAR_REPLAY_OUTPUT)"
