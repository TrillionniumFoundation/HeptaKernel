# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_reciprocal_div_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
RECIPROCAL_DIV_OUTPUT ?= build/native-linux-reciprocal-div-v1
RECIPROCAL_DIV_AUTHOR_REPORT ?= build/native-linux-reciprocal-div-v1-author.json
RECIPROCAL_DIV_BUILD_REPORT ?=
RECIPROCAL_DIV_SAVED_REPORT ?= $(RECIPROCAL_DIV_OUTPUT)/report.json
RECIPROCAL_DIV_REPLAY_OUTPUT ?= build/native-linux-reciprocal-div-v1-replay

.PHONY: check-native-linux-reciprocal-div-v1 native-linux-reciprocal-div-v1 verify-native-linux-reciprocal-div-v1

check-native-linux-reciprocal-div-v1:
	$(PYTHON) -I -S -B tools/author_linux_reciprocal_div_v1.py --check --report "$(RECIPROCAL_DIV_AUTHOR_REPORT)"

native-linux-reciprocal-div-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_reciprocal_div_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(RECIPROCAL_DIV_BUILD_REPORT)),--build-report "$(RECIPROCAL_DIV_BUILD_REPORT)",) --output "$(RECIPROCAL_DIV_OUTPUT)"

verify-native-linux-reciprocal-div-v1:
	$(PYTHON) -I -S -B tests/replay_linux_reciprocal_div_v1.py --report "$(RECIPROCAL_DIV_SAVED_REPORT)" --output "$(RECIPROCAL_DIV_REPLAY_OUTPUT)"
