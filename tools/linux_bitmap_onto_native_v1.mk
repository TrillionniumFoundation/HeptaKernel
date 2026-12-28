# Native correctness qualification for the existing bounded Linux bitmap_onto HIA.
PYTHON ?= python3
HIA_ONTO_NATIVE_OUTPUT ?= $(CURDIR)/build/linux-bitmap-onto-native-v1
HIA_ONTO_CORE_COMPILER ?=
HIA_ONTO_DISJOINT_COMPILER_DIR ?=

.PHONY: check-linux-bitmap-onto-native-data build-linux-bitmap-onto-native run-linux-bitmap-onto-native verify-linux-bitmap-onto-native
check-linux-bitmap-onto-native-data:
	$(PYTHON) -I -S -B tools/author_linux_bitmap_onto_native_v1.py --output "$(HIA_ONTO_NATIVE_OUTPUT)/derivation"
	$(PYTHON) -I -S -B tests/test_linux_bitmap_onto_native_cases_v1.py --output "$(HIA_ONTO_NATIVE_OUTPUT)/adapter"

build-linux-bitmap-onto-native:
	$(PYTHON) -I -S -B tests/linux_bitmap_onto_native_v1.py build --component bitmap_onto --core-compiler "$(HIA_ONTO_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_ONTO_DISJOINT_COMPILER_DIR)" --output "$(HIA_ONTO_NATIVE_OUTPUT)/build"

run-linux-bitmap-onto-native:
	$(PYTHON) -I -S -B tests/linux_bitmap_onto_native_v1.py run --build-report "$(HIA_ONTO_NATIVE_OUTPUT)/build/report.json" --output "$(HIA_ONTO_NATIVE_OUTPUT)/host"

verify-linux-bitmap-onto-native:
	$(PYTHON) -I -S -B tests/linux_bitmap_onto_native_v1.py verify --report "$(HIA_ONTO_NATIVE_OUTPUT)/host/report.json" --output "$(HIA_ONTO_NATIVE_OUTPUT)/saved"
