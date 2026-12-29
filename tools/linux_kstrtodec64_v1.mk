# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_kstrtodec64_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
KSTRTODEC64_OUTPUT ?= build/native-linux-kstrtodec64-v1
KSTRTODEC64_AUTHOR_REPORT ?= build/native-linux-kstrtodec64-v1-author.json
KSTRTODEC64_BUILD_OUTPUT ?= build/native-linux-kstrtodec64-v1-build
KSTRTODEC64_BUILD_REPORT ?=
KSTRTODEC64_SAVED_REPORT ?= $(KSTRTODEC64_OUTPUT)/report.json
KSTRTODEC64_REPLAY_OUTPUT ?= build/native-linux-kstrtodec64-v1-replay

.PHONY: build-native-linux-kstrtodec64-v1 check-native-linux-kstrtodec64-v1 native-linux-kstrtodec64-v1 verify-native-linux-kstrtodec64-v1

build-native-linux-kstrtodec64-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_kstrtodec64_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(KSTRTODEC64_BUILD_OUTPUT)"

check-native-linux-kstrtodec64-v1:
	$(PYTHON) -I -S -B tools/author_linux_kstrtodec64_v1.py --check --report "$(KSTRTODEC64_AUTHOR_REPORT)"

native-linux-kstrtodec64-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(KSTRTODEC64_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_kstrtodec64_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(KSTRTODEC64_BUILD_REPORT)" --output "$(KSTRTODEC64_OUTPUT)"

verify-native-linux-kstrtodec64-v1:
	$(PYTHON) -I -S -B tests/replay_linux_kstrtodec64_v1.py --report "$(KSTRTODEC64_SAVED_REPORT)" --output "$(KSTRTODEC64_REPLAY_OUTPUT)"
