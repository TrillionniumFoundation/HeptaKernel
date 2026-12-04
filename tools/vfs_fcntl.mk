# Native descriptor/flag updates use the locked production HIA compiler.
.PHONY: test-vfs-fd-fcntl
test-vfs-fd-fcntl: check-compiler | build
	@set -eu; out=$$(mktemp -d build/fcntl.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_fd_fcntl.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/vfs-fd-fcntl-report.json

test: test-vfs-fd-fcntl
