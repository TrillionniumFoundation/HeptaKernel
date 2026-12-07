# Independent direct CPL3 page-fault capture and bounded demand-zero callback.
HEPTA_PF_USER_UPSTREAM_ROOT ?=
HEPTA_PF_USER_COMPILER_DIR ?= build/hia-pf-user-compiler
NATIVE_PF_USER_OUTPUT ?= build/native-pf-user

.PHONY: bootstrap-hia-pf-user test-native-pf-user

bootstrap-hia-pf-user:
	$(PYTHON) -B tools/bootstrap_hia_pf_user.py --root "$(HEPTA_PF_USER_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(HEPTA_PF_USER_COMPILER_DIR)"

test-native-pf-user:
	$(PYTHON) -B tests/test_x86_pf_user.py --compiler-dir "$(HEPTA_PF_USER_COMPILER_DIR)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --upstream-root "$(HEPTA_PF_USER_UPSTREAM_ROOT)" --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" --output "$(NATIVE_PF_USER_OUTPUT)"
