# Direct native writes preserve owner ordering and avoid whole-page staging.
NATIVE_VFS_WRITE_USER_OUTPUT ?= build/native-vfs-write-user-host

.PHONY: test-vfs-write-user
test-vfs-write-user: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_write_user.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_WRITE_USER_OUTPUT)"
