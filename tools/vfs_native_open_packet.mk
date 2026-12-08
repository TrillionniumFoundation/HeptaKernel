# Native immutable saved-register/namespace packet construction for openat.
NATIVE_VFS_OPEN_PACKET_HOST_OUTPUT ?= build/native-vfs-open-packet-host
NATIVE_VFS_OPEN_PACKET_GUEST_OUTPUT ?= build/native-vfs-open-packet-guest

.PHONY: test-vfs-open-packet test-guest-native-vfs-open-packet
test-vfs-open-packet: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_open_packet.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_OPEN_PACKET_HOST_OUTPUT)"

test-guest-native-vfs-open-packet: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_open_packet_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_OPEN_PACKET_GUEST_OUTPUT)"
