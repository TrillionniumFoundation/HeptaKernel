# Common raw snapshot, request copy and linked I/O exercised in the same guest.
NATIVE_LINUX_VFS_COMBO_GUEST_OUTPUT ?= build/native-linux-vfs-combo-guest

.PHONY: test-guest-native-linux-vfs-combo
test-guest-native-linux-vfs-combo: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_linux_vfs_combo.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --link-views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_LINUX_VFS_COMBO_GUEST_OUTPUT)"
