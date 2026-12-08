# Fixed-page kernel staging with an independent reply tail.
NATIVE_VFS_USER_STAGING_OUTPUT ?= build/native-vfs-user-staging

.PHONY: test-vfs-user-staging
test-vfs-user-staging: check-compiler | build
	$(PYTHON) -I -S -B tests/test_vfs_user_staging.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_USER_STAGING_OUTPUT)"
