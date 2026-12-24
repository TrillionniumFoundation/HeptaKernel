PIPE_ALIAS_PYTHON ?= python3
PIPE_ALIAS_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
PIPE_ALIAS_OUTPUT ?= build/native-linux-pipe-alias-v1
.PHONY: test-native-linux-pipe-alias
test-native-linux-pipe-alias:
	"$(PIPE_ALIAS_PYTHON)" -I -B tests/test_linux_pipe_alias_v1_native.py --compiler "$(PIPE_ALIAS_COMPILER)" --output "$(PIPE_ALIAS_OUTPUT)"
