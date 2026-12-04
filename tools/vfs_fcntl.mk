# Native descriptor/flag updates use the locked production HIA compiler.
.PHONY: test-vfs-fd-fcntl test-vfs-fd-table-ops test-vfs-fd-exec-close test-guest-fcntl test-guest-fd-exec
test-vfs-fd-fcntl: check-compiler | build
	@set -eu; out=$$(mktemp -d build/fcntl.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_fd_fcntl.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/vfs-fd-fcntl-report.json

test-vfs-fd-table-ops: check-compiler | build
	@set -eu; out=$$(mktemp -d build/fd-table.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_fd_table_ops.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/vfs-fd-table-ops-report.json

test-vfs-fd-exec-close: check-compiler | build
	@set -eu; out=$$(mktemp -d build/fd-exec.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_fd_exec_close.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/vfs-fd-exec-close-report.json

test: test-vfs-fd-fcntl test-vfs-fd-table-ops test-vfs-fd-exec-close

test-guest-fcntl: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_fcntl.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_fcntl.py "$(QEMU)"

test: test-guest-fcntl

test-guest-fd-exec: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_fd_exec.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_fd_exec.py "$(QEMU)"

test: test-guest-fd-exec
