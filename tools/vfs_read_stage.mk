# Resident read staging followed by copied-prefix publication; user copier external.
NATIVE_VFS_READ_STAGE_OUTPUT ?= build/native-vfs-read-stage-host

.PHONY: test-vfs-read-stage
test-vfs-read-stage: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_read_stage.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_READ_STAGE_OUTPUT)"
