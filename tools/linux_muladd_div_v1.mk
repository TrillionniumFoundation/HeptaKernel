# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_muladd_div_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
MULADD_DIV_OUTPUT ?= build/native-linux-muladd-div-v1
MULADD_DIV_AUTHOR_REPORT ?= build/native-linux-muladd-div-v1-author.json
MULADD_DIV_BUILD_REPORT ?=
MULADD_DIV_SAVED_REPORT ?= $(MULADD_DIV_OUTPUT)/report.json
MULADD_DIV_REPLAY_OUTPUT ?= build/native-linux-muladd-div-v1-replay

.PHONY: check-native-linux-muladd-div-v1 native-linux-muladd-div-v1 verify-native-linux-muladd-div-v1

check-native-linux-muladd-div-v1:
	$(PYTHON) -I -S -B tools/author_linux_muladd_div_v1.py --check --report "$(MULADD_DIV_AUTHOR_REPORT)"

native-linux-muladd-div-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(MULADD_DIV_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_muladd_div_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(MULADD_DIV_BUILD_REPORT)" --output "$(MULADD_DIV_OUTPUT)"

verify-native-linux-muladd-div-v1:
	$(PYTHON) -I -S -B tests/replay_linux_muladd_div_v1.py --report "$(MULADD_DIV_SAVED_REPORT)" --output "$(MULADD_DIV_REPLAY_OUTPUT)"
