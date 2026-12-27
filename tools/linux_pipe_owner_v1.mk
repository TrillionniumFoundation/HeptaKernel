PIPE_OWNER_PYTHON ?= python3
PIPE_OWNER_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
PIPE_OWNER_OUTPUT ?= build/native-linux-pipe-owner-v1
.PHONY: test-native-linux-pipe-owner
test-native-linux-pipe-owner:
	"$(PIPE_OWNER_PYTHON)" -I -B tests/test_linux_pipe_owner_v1_native.py --compiler "$(PIPE_OWNER_COMPILER)" --output "$(PIPE_OWNER_OUTPUT)"
