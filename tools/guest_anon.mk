# Bounded actual CPL3 anonymous mappings; general Linux acceptance remains HOLD.
ifndef HEPTA_GUEST_ANON_MK
HEPTA_GUEST_ANON_MK := 1

.PHONY: test-guest-anon-native test-guest-anon-boot test-guest-anon-native-entry test-x86-user-return-frame test-guest-anon-native-return test-guest-anon

build/guest-anon-map.o: src/guest_anon_map.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.anon-map.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/guest-anon-map.so: build/guest-anon-map.o
	ld -shared -z noexecstack -o "$@" "$<"

build/guest-anon-shadow.o: src/guest_anon_shadow.hepta | build check-compiler
	@set -eu; tmp=$$(mktemp build/.anon-shadow.XXXXXX); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	env -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	undefined=$$(nm -u "$$tmp") && test -z "$$undefined" || exit 1; mv "$$tmp" "$@"

build/guest-anon-shadow.so: build/guest-anon-shadow.o
	ld -shared -z noexecstack -o "$@" "$<"

test-guest-anon-native: build/guest-anon-map.so build/guest-anon-shadow.so
	$(PYTHON) -B tests/test_guest_anon_native.py --map build/guest-anon-map.so \
	  --shadow build/guest-anon-shadow.so --compiler "$(HEPTA_COMPILER)"

test-guest-anon-boot: | build
	@set -eu; out=$$(mktemp -d build/guest-anon-qemu.XXXXXX); \
	$(PYTHON) -B tests/test_guest_anon_qemu.py --compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-anon-boot-report.json

test-guest-anon-native-entry: | build
	@set -eu; out=$$(mktemp -d build/guest-anon-native-entry.XXXXXX); \
	$(PYTHON) -B tests/test_guest_anon_qemu.py --native-entry --compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-anon-native-entry-report.json

HEPTA_USER_FRAME_COMPILER_DIR ?= build/hia-user-frame-compiler

test-x86-user-return-frame: | build check-compiler
	@set -eu; out=$$(mktemp -d build/user-return-frame.XXXXXX); \
	$(PYTHON) -B tests/test_x86_user_return_frame.py --compiler "$(HEPTA_COMPILER)" --output "$$out"; \
	cp "$$out/report.json" build/user-return-frame-native-report.json

test-guest-anon-native-return: | build
	@set -eu; out=$$(mktemp -d build/guest-anon-native-return.XXXXXX); \
	$(PYTHON) -B tests/test_guest_anon_qemu.py --native-return --compiler "$(HEPTA_COMPILER)" \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-anon-native-return-report.json

test-guest-anon: test-guest-anon-native test-x86-user-return-frame test-guest-anon-boot test-guest-anon-native-entry test-guest-anon-native-return
test: test-guest-anon-native test-x86-user-return-frame

endif
