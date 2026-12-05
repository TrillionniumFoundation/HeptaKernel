# Separately qualified full CPL3 integer-frame return profile.
HEPTA_USER_FRAME_COMPILER_DIR ?= .toolchain/user-frame-compiler
HEPTA_USER_FRAME_UPSTREAM_ROOT ?= .upstream/hepta-kernel
NATIVE_USER_FRAME_OUTPUT ?= build/native-user-frame-return

.PHONY: bootstrap-hia-user-frame test-x86-user-frame-return
bootstrap-hia-user-frame:
	$(PYTHON) -B tools/bootstrap_hia_user_frame.py --root "$(HEPTA_USER_FRAME_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(HEPTA_USER_FRAME_COMPILER_DIR)"

test-x86-user-frame-return:
	$(PYTHON) -B tests/test_x86_user_frame_return.py --compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --upstream-root "$(HEPTA_USER_FRAME_UPSTREAM_ROOT)" --qemu "$(QEMU)" --output "$(NATIVE_USER_FRAME_OUTPUT)"
