# Resident single HIA directory coordinator; not default syscall adoption.
EXT2_EMIT_PYTHON ?= python3
EXT2_EMIT_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_EMIT_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_EMIT_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_EMIT_OUTPUT ?= build/native-ext2-dir-emit-batch
EXT2_EMIT_SAVED_OUTPUT ?= build/native-ext2-dir-emit-batch-saved

.PHONY: native-ext2-dir-emit-batch native-ext2-dir-emit-batch-verify
native-ext2-dir-emit-batch:
	$(EXT2_EMIT_PYTHON) -I -S -B tests/test_ext2_dir_emit_batch.py --core-compiler "$(EXT2_EMIT_CORE_COMPILER)" --views-compiler-dir "$(EXT2_EMIT_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_EMIT_DISJOINT_COMPILER_DIR)" --output "$(EXT2_EMIT_OUTPUT)"
native-ext2-dir-emit-batch-verify:
	$(EXT2_EMIT_PYTHON) -I -S -B tests/test_ext2_dir_emit_batch.py --verify-only "$(EXT2_EMIT_OUTPUT)/report.json" --output "$(EXT2_EMIT_SAVED_OUTPUT)"
