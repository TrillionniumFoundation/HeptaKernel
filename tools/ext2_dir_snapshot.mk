# Resident ext2 directory records only; no default kernel selection.
EXT2_SNAPSHOT_PYTHON ?= python3
EXT2_SNAPSHOT_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_SNAPSHOT_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_SNAPSHOT_OUTPUT ?= build/native-ext2-dir-snapshot
EXT2_SNAPSHOT_SAVED_OUTPUT ?= build/native-ext2-dir-snapshot-saved

.PHONY: native-ext2-dir-snapshot native-ext2-dir-snapshot-verify
native-ext2-dir-snapshot:
	$(EXT2_SNAPSHOT_PYTHON) -I -S -B tests/test_ext2_dir_snapshot.py --core-compiler "$(EXT2_SNAPSHOT_CORE_COMPILER)" --views-compiler-dir "$(EXT2_SNAPSHOT_VIEWS_COMPILER_DIR)" --output "$(EXT2_SNAPSHOT_OUTPUT)"
native-ext2-dir-snapshot-verify:
	$(EXT2_SNAPSHOT_PYTHON) -I -S -B tests/test_ext2_dir_snapshot.py --verify-only "$(EXT2_SNAPSHOT_OUTPUT)/report.json" --output "$(EXT2_SNAPSHOT_SAVED_OUTPUT)"
