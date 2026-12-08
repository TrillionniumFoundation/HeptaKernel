# Separate corrected emulator profile. The normal QEMU pin remains unchanged.
HEPTA_PF_RSVD_RUNTIME_DIR ?= build/qemu-pf-rsvd-runtime
QEMU_PF_SOURCE_ARCHIVE ?=
QEMU_PF_DEBIAN_ARCHIVE ?=
QEMU_PF_FIRMWARE_DIR ?= /usr/share/qemu
QEMU_PF_LIBRARY_DIR ?=
QEMU_PF_BUILD_JOBS ?= 4
NATIVE_PF_RSVD_OUTPUT ?= build/native-pf-rsvd-runtime

.PHONY: bootstrap-qemu-pf-rsvd test-native-pf-rsvd-runtime

bootstrap-qemu-pf-rsvd:
	$(PYTHON) -B tools/bootstrap_qemu_pf_rsvd.py --source-archive "$(QEMU_PF_SOURCE_ARCHIVE)" --debian-archive "$(QEMU_PF_DEBIAN_ARCHIVE)" --firmware-dir "$(QEMU_PF_FIRMWARE_DIR)" $(if $(strip $(QEMU_PF_LIBRARY_DIR)),--library-dir "$(QEMU_PF_LIBRARY_DIR)",) --jobs "$(QEMU_PF_BUILD_JOBS)" --output "$(HEPTA_PF_RSVD_RUNTIME_DIR)"

test-native-pf-rsvd-runtime:
	$(PYTHON) -B tests/test_x86_pf_rsvd_runtime.py --runtime-dir "$(HEPTA_PF_RSVD_RUNTIME_DIR)" --original-qemu-binary "$(QEMU_BINARY)" --compiler-dir "$(HEPTA_PF_USER_COMPILER_DIR)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --upstream-root "$(HEPTA_PF_USER_UPSTREAM_ROOT)" --output "$(NATIVE_PF_RSVD_OUTPUT)"
