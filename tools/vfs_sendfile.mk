# Optional ordinary Core stream owner. Invoke with -f Makefile -f tools/vfs_sendfile.mk.
.PHONY: test-vfs-sendfile
build/vfs-stream.hepta: src/x86_vfs_sendfile.inc.hepta src/x86_vfs_exec_io_syscalls.hepta tools/vfs_sendfile.mk | build
	@set -eu; printf '%s  %s\n' '30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2' src/x86_vfs_exec_io_syscalls.hepta | sha256sum -c -; \
	tmp=$$(mktemp build/.stream.XXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	cat "$<" > "$$tmp"; tail -n +2 src/x86_vfs_exec_io_syscalls.hepta >> "$$tmp"; mv "$$tmp" "$@"

build/vfs-stream.o: build/vfs-stream.hepta | check-compiler
	@set -eu; tmp=$$(mktemp build/.stream.XXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp"); test -z "$$undefined"; mv "$$tmp" "$@"

test-vfs-sendfile: build/vfs-stream.o
	$(PYTHON) -I -S -B tests/test_x86_vfs_sendfile.py "$(HEPTA_COMPILER)" "$<"
