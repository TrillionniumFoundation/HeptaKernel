# Ordinary eight-object retirement observations; default runtime is unchanged.
DIRECTORY327_RETIREMENT_CORE ?= .toolchain/core-compiler/native-compiler-rebuilt-2
DIRECTORY327_RETIREMENT_VIEWS ?= .toolchain/views-compiler
DIRECTORY327_RETIREMENT_DISJOINT ?= .toolchain/disjoint-compiler
DIRECTORY327_RETIREMENT_OUTPUT ?= build/directory-workspace327-retirement-native
DIRECTORY327_RETIREMENT_SAVED_OUTPUT ?= build/directory-workspace327-retirement-saved

.PHONY: test-directory-workspace327-retirement-native-source test-directory-workspace327-retirement-native test-directory-workspace327-retirement-saved

test-directory-workspace327-retirement-native-source:
	python3 -I -S -B tests/test_directory_workspace327_retirement_source.py -v

test-directory-workspace327-retirement-native:
	python3 -I -S -B tests/test_directory_workspace327_retirement.py --core-compiler "$(DIRECTORY327_RETIREMENT_CORE)" --views-compiler-dir "$(DIRECTORY327_RETIREMENT_VIEWS)" --disjoint-compiler-dir "$(DIRECTORY327_RETIREMENT_DISJOINT)" --output "$(DIRECTORY327_RETIREMENT_OUTPUT)"

test-directory-workspace327-retirement-saved:
	python3 -I -S -B tests/test_directory_workspace327_retirement.py --verify-only "$(DIRECTORY327_RETIREMENT_OUTPUT)/report.json" --output "$(DIRECTORY327_RETIREMENT_SAVED_OUTPUT)"
