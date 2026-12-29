# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_int_pow_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
INT_POW_OUTPUT ?= build/native-linux-int-pow-v1
INT_POW_AUTHOR_REPORT ?= build/native-linux-int-pow-v1-author.json
INT_POW_BUILD_REPORT ?=
INT_POW_SAVED_REPORT ?= $(INT_POW_OUTPUT)/report.json
INT_POW_REPLAY_OUTPUT ?= build/native-linux-int-pow-v1-replay

.PHONY: check-native-linux-int-pow-v1 native-linux-int-pow-v1 verify-native-linux-int-pow-v1

check-native-linux-int-pow-v1:
	$(PYTHON) -I -S -B tools/author_linux_int_pow_v1.py --check --report "$(INT_POW_AUTHOR_REPORT)"

native-linux-int-pow-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_int_pow_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(INT_POW_BUILD_REPORT)),--build-report "$(INT_POW_BUILD_REPORT)",) --output "$(INT_POW_OUTPUT)"

verify-native-linux-int-pow-v1:
	$(PYTHON) -I -S -B tests/replay_linux_int_pow_v1.py --report "$(INT_POW_SAVED_REPORT)" --output "$(INT_POW_REPLAY_OUTPUT)"
