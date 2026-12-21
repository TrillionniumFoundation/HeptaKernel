# Explicit normalized-path owner selection in an existing, admitted VFS graph.
VFS_OPEN_NORMALIZED_DONOR_REPORT ?= build/native-linux-vfs-dispatch-bundle/report.json
VFS_OPEN_NORMALIZED_BUILD_OUTPUT ?= build/native-vfs-open-normalized-build
VFS_OPEN_NORMALIZED_TEST_OUTPUT ?= build/native-vfs-open-normalized-test

.PHONY: test-vfs-open-normalized-contract build-vfs-open-normalized test-vfs-open-normalized
test-vfs-open-normalized-contract:
	$(PYTHON) -I -S -B tools/author_x86_vfs_open_normalized.py --check
	$(PYTHON) -I -S -B tests/test_vfs_open_normalized_contract.py

build-vfs-open-normalized: check-compiler | build
	$(PYTHON) -I -S -B tests/vfs_open_normalized_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --donor-report "$(VFS_OPEN_NORMALIZED_DONOR_REPORT)" \
	  --output "$(VFS_OPEN_NORMALIZED_BUILD_OUTPUT)"

test-vfs-open-normalized: check-compiler | build
	$(PYTHON) -I -S -B tests/test_vfs_open_normalized.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --build-report "$(VFS_OPEN_NORMALIZED_BUILD_OUTPUT)/report.json" \
	  --output "$(VFS_OPEN_NORMALIZED_TEST_OUTPUT)"
