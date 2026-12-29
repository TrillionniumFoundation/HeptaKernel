# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_sort_words_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
SORT_WORDS_OUTPUT ?= build/native-linux-sort-words-v1
SORT_WORDS_AUTHOR_REPORT ?= build/native-linux-sort-words-v1-author.json
SORT_WORDS_BUILD_REPORT ?=
SORT_WORDS_SAVED_REPORT ?= $(SORT_WORDS_OUTPUT)/report.json
SORT_WORDS_REPLAY_OUTPUT ?= build/native-linux-sort-words-v1-replay

.PHONY: check-native-linux-sort-words-v1 native-linux-sort-words-v1 verify-native-linux-sort-words-v1

check-native-linux-sort-words-v1:
	$(PYTHON) -I -S -B tools/author_linux_sort_words_v1.py --check --report "$(SORT_WORDS_AUTHOR_REPORT)"

native-linux-sort-words-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_sort_words_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(SORT_WORDS_BUILD_REPORT)),--build-report "$(SORT_WORDS_BUILD_REPORT)",) --output "$(SORT_WORDS_OUTPUT)"

verify-native-linux-sort-words-v1:
	$(PYTHON) -I -S -B tests/replay_linux_sort_words_v1.py --report "$(SORT_WORDS_SAVED_REPORT)" --output "$(SORT_WORDS_REPLAY_OUTPUT)"
