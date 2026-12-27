PIPE_GUEST_PYTHON ?= python3
PIPE_GUEST_OUTPUT ?= build/native-linux-pipe-guest-v1
.PHONY: test-native-linux-pipe-guest replay-native-linux-pipe-guest
test-native-linux-pipe-guest:
	"$(PIPE_GUEST_PYTHON)" -B tests/test_guest_native_linux_pipe_frame_v1.py --out "$(PIPE_GUEST_OUTPUT)" --disjoint "$(PIPE_GUEST_DISJOINT)" --kernel "$(PIPE_GUEST_KERNEL)" --capture "$(PIPE_GUEST_CAPTURE)" --qemu "$(PIPE_GUEST_QEMU)" --qemu_binary "$(PIPE_GUEST_QEMU_BINARY)"
replay-native-linux-pipe-guest:
	"$(PIPE_GUEST_PYTHON)" -B tests/replay_linux_pipe_guest_v1.py
