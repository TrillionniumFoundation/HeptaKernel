# SPDX-License-Identifier: GPL-2.0-only
# Additive, isolated bootstrap lease; original providers and targets are retained.
PYTHON ?= python3
WORKSPACE_LEASE_V1_KERNEL_COMPILER ?= .toolchain/kernel-compiler
WORKSPACE_LEASE_V1_NATIVE_OUTPUT ?= build/workspace-lease-v1/native
WORKSPACE_LEASE_V1_RUNTIME_OUTPUT ?= build/workspace-lease-v1/runtime
WORKSPACE_LEASE_V1_GUEST_OUTPUT ?= build/workspace-lease-v1/guests
WORKSPACE_LEASE_V1_PRIOR_REPORT ?=
WORKSPACE_LEASE_V1_PRIOR_READBACK ?=
WORKSPACE_LEASE_V1_QEMU ?=
WORKSPACE_LEASE_V1_QEMU_BINARY ?=

.PHONY: native-workspace-lease-v1 check-native-workspace-lease-v1 workspace-lease-v1-runtime check-workspace-lease-v1-runtime guest-workspace-lease-v1 check-guest-workspace-lease-v1

native-workspace-lease-v1:
	$(PYTHON) -B tools/author_disk_init_workspace_lease_v1.py --check
	$(PYTHON) -B tests/disk_init_workspace_lease_v1_build_support.py --kernel-compiler-dir "$(WORKSPACE_LEASE_V1_KERNEL_COMPILER)" --output "$(WORKSPACE_LEASE_V1_NATIVE_OUTPUT)"

check-native-workspace-lease-v1:
	$(PYTHON) -B tests/disk_init_workspace_lease_v1_build_support.py --verify-report "$(WORKSPACE_LEASE_V1_NATIVE_OUTPUT)/report.json"

workspace-lease-v1-runtime:
	$(PYTHON) -B tools/build_disk_init_workspace_lease_v1_runtime.py --prior-report "$(WORKSPACE_LEASE_V1_PRIOR_REPORT)" --prior-readback "$(WORKSPACE_LEASE_V1_PRIOR_READBACK)" --component-report "$(WORKSPACE_LEASE_V1_NATIVE_OUTPUT)/report.json" --output "$(WORKSPACE_LEASE_V1_RUNTIME_OUTPUT)"

check-workspace-lease-v1-runtime:
	$(PYTHON) -B tools/build_disk_init_workspace_lease_v1_runtime.py --verify-report "$(WORKSPACE_LEASE_V1_RUNTIME_OUTPUT)/report.json"

guest-workspace-lease-v1:
	$(PYTHON) -B tests/test_guest_disk_init_workspace_lease_v1.py --runtime-report "$(WORKSPACE_LEASE_V1_RUNTIME_OUTPUT)/report.json" --qemu "$(WORKSPACE_LEASE_V1_QEMU)" --qemu-binary "$(WORKSPACE_LEASE_V1_QEMU_BINARY)" --output "$(WORKSPACE_LEASE_V1_GUEST_OUTPUT)"

check-guest-workspace-lease-v1:
	$(PYTHON) -B tests/replay_disk_init_workspace_lease_v1.py --report "$(WORKSPACE_LEASE_V1_GUEST_OUTPUT)/report.json"
