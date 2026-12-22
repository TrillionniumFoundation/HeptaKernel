# Native resident linux_dirent64 emission; no default syscall selection.
DIRENT64_PYTHON ?= python3
DIRENT64_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
DIRENT64_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
DIRENT64_OUTPUT ?= build/native-linux-dirent64-batch
DIRENT64_SAVED_OUTPUT ?= build/native-linux-dirent64-batch-saved
DIRENT64_RECORDS_OUTPUT ?= build/native-linux-dirent64-batch-records

.PHONY: native-linux-dirent64-batch native-linux-dirent64-batch-verify native-linux-dirent64-batch-records

native-linux-dirent64-batch:
	$(DIRENT64_PYTHON) -I -S -B tests/test_linux_dirent64_batch.py --core-compiler "$(DIRENT64_CORE_COMPILER)" --views-compiler-dir "$(DIRENT64_VIEWS_COMPILER_DIR)" --output "$(DIRENT64_OUTPUT)"

native-linux-dirent64-batch-verify:
	$(DIRENT64_PYTHON) -I -S -B tests/test_linux_dirent64_batch.py --verify-only "$(DIRENT64_OUTPUT)/report.json" --output "$(DIRENT64_SAVED_OUTPUT)"

native-linux-dirent64-batch-records:
	$(DIRENT64_PYTHON) -I -S -B tests/test_linux_dirent64_batch_records.py --views-compiler-dir "$(DIRENT64_VIEWS_COMPILER_DIR)" --output "$(DIRENT64_RECORDS_OUTPUT)"
