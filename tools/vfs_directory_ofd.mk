# Directory reads through the live canonical FD/OFD owner. Outputs must be fresh.
VFS_DIRECTORY_OFD_PYTHON ?= python3
VFS_DIRECTORY_OFD_OUTPUT ?= build/vfs-directory-ofd
VFS_DIRECTORY_OFD_BUILD_REPORT ?= $(VFS_DIRECTORY_OFD_OUTPUT)/build/report.json
VFS_DIRECTORY_OFD_CONTROLS_OUTPUT ?= build/vfs-directory-ofd-controls

.PHONY: check-vfs-directory-ofd-source test-vfs-directory-ofd verify-vfs-directory-ofd test-vfs-directory-ofd-controls
check-vfs-directory-ofd-source:
	"$(VFS_DIRECTORY_OFD_PYTHON)" -I -S -B tools/author_vfs_directory_ofd.py

test-vfs-directory-ofd:
	"$(VFS_DIRECTORY_OFD_PYTHON)" -I -S -B tests/test_vfs_directory_ofd.py --core-compiler "$(HEPTA_COMPILER)" --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" --output "$(VFS_DIRECTORY_OFD_OUTPUT)"

verify-vfs-directory-ofd:
	"$(VFS_DIRECTORY_OFD_PYTHON)" -I -S -B tests/test_vfs_directory_ofd.py --verify-only "$(VFS_DIRECTORY_OFD_OUTPUT)/report.json"

test-vfs-directory-ofd-controls:
	"$(VFS_DIRECTORY_OFD_PYTHON)" -I -S -B tests/test_vfs_directory_ofd_controls.py --build-report "$(VFS_DIRECTORY_OFD_BUILD_REPORT)" --output "$(VFS_DIRECTORY_OFD_CONTROLS_OUTPUT)"
