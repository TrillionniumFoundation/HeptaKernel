# Explicit single-process wait4 candidate stages; each output must be fresh.
# Original runtime101 and all original provider objects are retained.
WAIT4_NOCHILD_PYTHON ?= python3
WAIT4_NOCHILD_BASELINE_REPOSITORY ?= $(CURDIR)
WAIT4_NOCHILD_BASELINE_REPORT ?= build/disk-init-runtime/report.json
WAIT4_NOCHILD_USER_VIEWS_COMPILER_DIR ?= .toolchain/user-views-compiler
WAIT4_NOCHILD_COMPILE_OUTPUT ?= build/disk-init-wait4-nochild-compile
WAIT4_NOCHILD_COMPILE_REPORT ?= $(WAIT4_NOCHILD_COMPILE_OUTPUT)/report.json
WAIT4_NOCHILD_IMAGE_OUTPUT ?= build/disk-init-wait4-nochild-image
WAIT4_NOCHILD_IMAGE_REPORT ?= $(WAIT4_NOCHILD_IMAGE_OUTPUT)/report.json
WAIT4_NOCHILD_HOST_OUTPUT ?= build/disk-init-wait4-nochild-host
WAIT4_NOCHILD_HOST_REPORT ?= $(WAIT4_NOCHILD_HOST_OUTPUT)/report.json
WAIT4_NOCHILD_GUEST_OUTPUT ?= build/disk-init-wait4-nochild-guest
WAIT4_NOCHILD_GUEST_REPORT ?= $(WAIT4_NOCHILD_GUEST_OUTPUT)/report.json
WAIT4_NOCHILD_READBACK_OUTPUT ?= build/disk-init-wait4-nochild-guest-readback
WAIT4_NOCHILD_QEMU ?= qemu-system-x86_64
WAIT4_NOCHILD_QEMU_BINARY ?= $(WAIT4_NOCHILD_QEMU)
WAIT4_NOCHILD_TOOL_QUALIFICATION ?= build/disk-init-wait4-nochild-tools/report.json
WAIT4_NOCHILD_LINUX_REFERENCE_OUTPUT ?= build/disk-init-wait4-nochild-linux-reference

.PHONY: check-disk-init-wait4-nochild-source build-disk-init-wait4-nochild-frame verify-disk-init-wait4-nochild-frame build-disk-init-wait4-nochild-image verify-disk-init-wait4-nochild-image test-disk-init-wait4-nochild-native verify-disk-init-wait4-nochild-native test-disk-init-wait4-nochild-guest verify-disk-init-wait4-nochild-guest
.PHONY: test-disk-init-wait4-nochild-linux-reference verify-disk-init-wait4-nochild-linux-reference

check-disk-init-wait4-nochild-source:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tools/author_disk_init_wait4_nochild_frame.py
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_frame.py
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_integration_sources.py
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_routing.py
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_tool_environment.py

test-disk-init-wait4-nochild-linux-reference:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_linux_reference.py --output "$(WAIT4_NOCHILD_LINUX_REFERENCE_OUTPUT)"

verify-disk-init-wait4-nochild-linux-reference:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_linux_reference.py --verify-existing "$(WAIT4_NOCHILD_LINUX_REFERENCE_OUTPUT)"

build-disk-init-wait4-nochild-frame:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/disk_init_wait4_nochild_frame_build_support.py --user-views-compiler-dir "$(WAIT4_NOCHILD_USER_VIEWS_COMPILER_DIR)" --output "$(WAIT4_NOCHILD_COMPILE_OUTPUT)"

verify-disk-init-wait4-nochild-frame:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/disk_init_wait4_nochild_frame_build_support.py --verify-report "$(WAIT4_NOCHILD_COMPILE_REPORT)"

build-disk-init-wait4-nochild-image:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tools/build_disk_init_wait4_nochild_runtime.py --baseline-repository "$(WAIT4_NOCHILD_BASELINE_REPOSITORY)" --baseline-runtime-report "$(WAIT4_NOCHILD_BASELINE_REPORT)" --candidate-report "$(WAIT4_NOCHILD_COMPILE_REPORT)" --output "$(WAIT4_NOCHILD_IMAGE_OUTPUT)"

verify-disk-init-wait4-nochild-image:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tools/build_disk_init_wait4_nochild_runtime.py --verify-report "$(WAIT4_NOCHILD_IMAGE_REPORT)"

test-disk-init-wait4-nochild-native:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_native.py --image-report "$(WAIT4_NOCHILD_IMAGE_REPORT)" --output "$(WAIT4_NOCHILD_HOST_OUTPUT)"

verify-disk-init-wait4-nochild-native:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_native.py --verify-report "$(WAIT4_NOCHILD_HOST_REPORT)"

test-disk-init-wait4-nochild-guest:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_guest.py --image-report "$(WAIT4_NOCHILD_IMAGE_REPORT)" --qemu "$(WAIT4_NOCHILD_QEMU)" --qemu-binary "$(WAIT4_NOCHILD_QEMU_BINARY)" --tool-qualification "$(WAIT4_NOCHILD_TOOL_QUALIFICATION)" --output "$(WAIT4_NOCHILD_GUEST_OUTPUT)"

verify-disk-init-wait4-nochild-guest:
	"$(WAIT4_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_wait4_nochild_guest.py --verify-report "$(WAIT4_NOCHILD_GUEST_REPORT)" --output "$(WAIT4_NOCHILD_READBACK_OUTPUT)"
