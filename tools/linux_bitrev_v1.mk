# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root: make -f tools/linux_bitrev_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
BITREV_OUTPUT ?= build/native-linux-bitrev-v1

.PHONY: check-native-linux-bitrev-v1 native-linux-bitrev-v1 verify-native-linux-bitrev-v1

check-native-linux-bitrev-v1:
	$(PYTHON) -I -S -B tools/author_linux_bitrev_v1.py

native-linux-bitrev-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_bitrev_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(BITREV_OUTPUT)"

verify-native-linux-bitrev-v1:
	$(PYTHON) -I -S -B tests/replay_linux_bitrev_v1.py --report "$(BITREV_OUTPUT)/report.json"
