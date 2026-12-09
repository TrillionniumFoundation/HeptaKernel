# Publish only an admitted trusted staged prefix; no user-copy fault recovery here.
NATIVE_VFS_WRITE_COMMIT_OUTPUT ?= build/native-vfs-write-commit-host

.PHONY: test-vfs-write-commit
test-vfs-write-commit: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_write_commit.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_WRITE_COMMIT_OUTPUT)"
