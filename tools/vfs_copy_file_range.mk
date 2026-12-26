# Opt-in x86-64 stream and range-copy owner. The original stream target is unchanged.
include tools/vfs_sendfile.mk
.PHONY: test-vfs-copy-file-range
build/vfs-transfer.hepta: src/x86_vfs_copy_file_range.inc.hepta build/vfs-stream.hepta tools/vfs_copy_file_range.mk | build
	@set -eu; tmp=$$(mktemp build/.transfer.XXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	cat "$<" > "$$tmp"; tail -n +2 build/vfs-stream.hepta >> "$$tmp"; mv "$$tmp" "$@"

build/vfs-transfer.o: build/vfs-transfer.hepta | check-compiler
	@set -eu; tmp=$$(mktemp build/.transfer.XXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp"); test -z "$$undefined"; mv "$$tmp" "$@"

test-vfs-copy-file-range: build/vfs-transfer.o
	$(PYTHON) -I -S -B tests/test_x86_vfs_copy_file_range.py "$(HEPTA_COMPILER)" "$<"
