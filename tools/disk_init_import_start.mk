# Standalone import-start qualification; does not select a production runtime.
# Included by the root Makefile and also usable as an independent Make file.
PYTHON ?= python3
HEPTA_COMPILER ?= .toolchain/core-compiler/native-compiler
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= .toolchain/link-disjoint-compiler
HEPTA_LINK_SUBVIEWS_COMPILER_DIR ?= .toolchain/link-subviews-compiler
HEPTA_COMPACT_COMPILER_DIR ?= .toolchain/compact-compiler
HEPTA_COMPACT_SOURCE_ROOT ?= .toolchain/compact-source
DISK_INIT_IMPORT_START_OUTPUT ?= build/disk-init-import-start-native
DISK_INIT_IMPORT_START_TEST_OUTPUT ?= build/disk-init-import-start-host

.PHONY: disk-init-import-start test-native-disk-init-import-start verify-native-disk-init-import-start
disk-init-import-start:
	$(PYTHON) -I -S -B tests/disk_init_import_start_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --compact-compiler-dir "$(HEPTA_COMPACT_COMPILER_DIR)" \
	  --compact-source-root "$(HEPTA_COMPACT_SOURCE_ROOT)" \
	  --output "$(DISK_INIT_IMPORT_START_OUTPUT)"

test-native-disk-init-import-start: disk-init-import-start
	$(PYTHON) -I -S -B tests/test_disk_init_import_start.py \
	  --native-report "$(DISK_INIT_IMPORT_START_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_IMPORT_START_TEST_OUTPUT)"

# Saved verification observes the existing build and campaign without rerunning
# native subjects. Keep the build and host output directories together.
verify-native-disk-init-import-start:
	$(PYTHON) -I -S -B tests/disk_init_import_start_build_support.py \
	  --verify-only "$(DISK_INIT_IMPORT_START_OUTPUT)/report.json"
	$(PYTHON) -I -S -B tests/test_disk_init_import_start.py \
	  --verify-only "$(DISK_INIT_IMPORT_START_TEST_OUTPUT)"
