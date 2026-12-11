# Separately locked fixed-window copy with direct native supervisor #PF recovery.
HEPTA_USERCOPY_UPSTREAM_ROOT ?= .upstream/hepta-kernel
HEPTA_USERCOPY_COMPILER_DIR ?= .toolchain/usercopy-compiler
NATIVE_USERCOPY_OUTPUT ?= build/native-usercopy
NATIVE_USERCOPY_CONTROLS_OUTPUT ?= build/native-usercopy-controls
NATIVE_USERCOPY_VFS_OUTPUT ?= build/native-usercopy-vfs

.PHONY: bootstrap-hia-usercopy test-native-usercopy test-native-usercopy-controls test-native-usercopy-vfs

bootstrap-hia-usercopy:
	$(PYTHON) -B tools/bootstrap_hia_usercopy.py \
	  --root "$(HEPTA_USERCOPY_UPSTREAM_ROOT)" \
	  --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_USERCOPY_COMPILER_DIR)"

test-native-usercopy:
	$(PYTHON) -B tests/test_x86_usercopy.py \
	  --compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(strip $(QEMU_BINARY)),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_USERCOPY_OUTPUT)"

test-native-usercopy-controls:
	$(PYTHON) -B tests/test_x86_usercopy_controls.py \
	  --root "$(HEPTA_USERCOPY_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_USERCOPY_CONTROLS_OUTPUT)"

test-native-usercopy-vfs:
	$(PYTHON) -B tests/test_x86_usercopy_vfs.py \
	  --compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_USERCOPY_VFS_OUTPUT)"

HEPTA_KERNEL_VIEWS_UPSTREAM_ROOT ?= $(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)
HEPTA_KERNEL_VIEWS_COMPILER_DIR ?= .toolchain/kernel-views-compiler
NATIVE_VFS_USERCOPY_COORDINATOR_OUTPUT ?= build/native-vfs-usercopy-coordinator

.PHONY: bootstrap-hia-kernel-views test-native-vfs-usercopy-coordinator

bootstrap-hia-kernel-views:
	$(PYTHON) -B tools/bootstrap_hia_kernel_views.py \
	  --root "$(HEPTA_KERNEL_VIEWS_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(HEPTA_KERNEL_VIEWS_COMPILER_DIR)"

test-native-vfs-usercopy-coordinator:
	$(PYTHON) -B tests/test_x86_vfs_usercopy_coordinator.py \
	  --compiler-dir "$(HEPTA_KERNEL_VIEWS_COMPILER_DIR)" \
	  --usercopy-compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VFS_USERCOPY_COORDINATOR_OUTPUT)"

NATIVE_VFS_USERCOPY_SYSCALL_OUTPUT ?= build/native-vfs-usercopy-syscall

.PHONY: test-native-vfs-usercopy-syscall

test-native-vfs-usercopy-syscall:
	$(PYTHON) -B tests/test_x86_vfs_usercopy_syscall.py \
	  --compiler-dir "$(HEPTA_KERNEL_VIEWS_COMPILER_DIR)" \
	  --usercopy-compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VFS_USERCOPY_SYSCALL_OUTPUT)"

NATIVE_VFS_USERCOPY_DISPATCH_SYSCALL_OUTPUT ?= build/native-vfs-usercopy-dispatch-syscall

.PHONY: test-native-vfs-usercopy-dispatch-syscall

test-native-vfs-usercopy-dispatch-syscall:
	$(PYTHON) -B tests/test_x86_vfs_usercopy_dispatch_syscall.py \
	  --compiler-dir "$(HEPTA_KERNEL_VIEWS_COMPILER_DIR)" \
	  --usercopy-compiler-dir "$(HEPTA_USERCOPY_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VFS_USERCOPY_DISPATCH_SYSCALL_OUTPUT)"
