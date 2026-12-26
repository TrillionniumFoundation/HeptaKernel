# SPDX-License-Identifier: GPL-2.0-only
# Additive candidate consumers; does not select the default runtime profile.
PYTHON ?= python3
FAULT_VFS_RUNTIME_REPORT ?=
FAULT_VFS_QEMU ?=
FAULT_VFS_QEMU_BINARY ?=
FAULT_VFS_OUTPUT ?= build/disk-init-fault-controls-vfs14

.PHONY: test-disk-init-fault-controls-vfs-unit test-disk-init-fault-controls-vfs verify-disk-init-fault-controls-vfs

test-disk-init-fault-controls-vfs-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_vfs.py

test-disk-init-fault-controls-vfs:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_vfs.py \
	  --runtime-report "$(FAULT_VFS_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_VFS_QEMU)" --qemu-binary "$(FAULT_VFS_QEMU_BINARY)" \
	  --output "$(FAULT_VFS_OUTPUT)"

verify-disk-init-fault-controls-vfs:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_vfs.py \
	  --verify-report "$(FAULT_VFS_OUTPUT)/report.json"
