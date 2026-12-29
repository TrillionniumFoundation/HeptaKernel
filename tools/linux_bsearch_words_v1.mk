# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_bsearch_words_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
BSEARCH_WORDS_OUTPUT ?= build/native-linux-bsearch-words-v1
BSEARCH_WORDS_AUTHOR_REPORT ?= build/native-linux-bsearch-words-v1-author.json
BSEARCH_WORDS_BUILD_REPORT ?=
BSEARCH_WORDS_SAVED_REPORT ?= $(BSEARCH_WORDS_OUTPUT)/report.json
BSEARCH_WORDS_REPLAY_OUTPUT ?= build/native-linux-bsearch-words-v1-replay

.PHONY: check-native-linux-bsearch-words-v1 native-linux-bsearch-words-v1 verify-native-linux-bsearch-words-v1

check-native-linux-bsearch-words-v1:
	$(PYTHON) -I -S -B tools/author_linux_bsearch_words_v1.py --check --report "$(BSEARCH_WORDS_AUTHOR_REPORT)"

native-linux-bsearch-words-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_bsearch_words_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(BSEARCH_WORDS_BUILD_REPORT)),--build-report "$(BSEARCH_WORDS_BUILD_REPORT)",) --output "$(BSEARCH_WORDS_OUTPUT)"

verify-native-linux-bsearch-words-v1:
	$(PYTHON) -I -S -B tests/replay_linux_bsearch_words_v1.py --report "$(BSEARCH_WORDS_SAVED_REPORT)" --output "$(BSEARCH_WORDS_REPLAY_OUTPUT)"
