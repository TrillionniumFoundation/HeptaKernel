# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_rational_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
RATIONAL_OUTPUT ?= build/native-linux-rational-v1
RATIONAL_AUTHOR_REPORT ?= build/native-linux-rational-v1-author.json
RATIONAL_BUILD_REPORT ?=
RATIONAL_SAVED_REPORT ?= $(RATIONAL_OUTPUT)/report.json
RATIONAL_REPLAY_OUTPUT ?= build/native-linux-rational-v1-replay

.PHONY: check-native-linux-rational-v1 native-linux-rational-v1 verify-native-linux-rational-v1

check-native-linux-rational-v1:
	$(PYTHON) -I -S -B tools/author_linux_rational_v1.py --check --report "$(RATIONAL_AUTHOR_REPORT)"

native-linux-rational-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_rational_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(RATIONAL_BUILD_REPORT)),--build-report "$(RATIONAL_BUILD_REPORT)",) --output "$(RATIONAL_OUTPUT)"

verify-native-linux-rational-v1:
	$(PYTHON) -I -S -B tests/replay_linux_rational_v1.py --report "$(RATIONAL_SAVED_REPORT)" --output "$(RATIONAL_REPLAY_OUTPUT)"
