# Actual common Linux entry, unified HIA routing and native private staging.
NATIVE_VFS_UNIFIED_ROUTER_GUEST_OUTPUT ?= build/native-vfs-unified-router-guest

.PHONY: test-guest-native-vfs-unified-router
test-guest-native-vfs-unified-router: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_unified_router.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --link-views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --link-subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_UNIFIED_ROUTER_GUEST_OUTPUT)"
