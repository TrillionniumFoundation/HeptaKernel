PIPE_POLL_PYTHON ?= python3
PIPE_POLL_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
PIPE_POLL_OUTPUT ?= build/native-linux-pipe-poll-snapshot-v1
.PHONY: test-native-linux-pipe-poll-snapshot
test-native-linux-pipe-poll-snapshot:
	"$(PIPE_POLL_PYTHON)" -I -B tests/test_linux_pipe_poll_snapshot_v1_native.py --compiler "$(PIPE_POLL_COMPILER)" --output "$(PIPE_POLL_OUTPUT)"
