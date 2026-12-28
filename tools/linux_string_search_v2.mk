# SPDX-License-Identifier: GPL-2.0-only
# Fresh ordinary HIA string comparison/search qualification.
PYTHON ?= python3
LINUX_STRING_SEARCH_TEST_OUTPUT ?= build/linux-string-search-v2
LINUX_STRING_SEARCH_REPLAY_OUTPUT ?= build/linux-string-search-v2-replay-controls
LINUX_STRING_SEARCH_MUTANT_OUTPUT ?= build/linux-string-search-v2-mutants

.PHONY: check-linux-string-search-v2-source test-native-linux-string-search-v2 \
        test-linux-string-search-v2-replay test-linux-string-search-v2-mutants \
        test-linux-string-search-v2-all

check-linux-string-search-v2-source:
	$(PYTHON) -I -S -B tools/author_linux_string_search_v2.py --check

$(LINUX_STRING_SEARCH_TEST_OUTPUT)/report.json: src/linux_string_search_v2.hepta \
    compatibility/native-linux-string-search-v2-abi.json \
    tools/author_linux_string_search_v2.py tests/linux_string_search_v2_cases.py \
    tests/test_linux_string_search_v2_native.py tests/hia_primitives_native.py
	$(PYTHON) -I -S -B tools/author_linux_string_search_v2.py --check
	$(PYTHON) -I -S -B tests/test_linux_string_search_v2_native.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(LINUX_STRING_SEARCH_TEST_OUTPUT)"

test-native-linux-string-search-v2: $(LINUX_STRING_SEARCH_TEST_OUTPUT)/report.json
	$(PYTHON) -I -S -B tests/test_linux_string_search_v2_native.py --verify-only "$<"

test-linux-string-search-v2-replay: $(LINUX_STRING_SEARCH_TEST_OUTPUT)/report.json
	$(PYTHON) -I -S -B tests/test_linux_string_search_v2_replay.py \
	  --report "$<" --output "$(LINUX_STRING_SEARCH_REPLAY_OUTPUT)"

test-linux-string-search-v2-mutants: $(LINUX_STRING_SEARCH_TEST_OUTPUT)/report.json
	$(PYTHON) -I -S -B tests/test_linux_string_search_v2_mutants.py \
	  --report "$<" --output "$(LINUX_STRING_SEARCH_MUTANT_OUTPUT)"

test-linux-string-search-v2-all: test-native-linux-string-search-v2 \
    test-linux-string-search-v2-replay test-linux-string-search-v2-mutants
