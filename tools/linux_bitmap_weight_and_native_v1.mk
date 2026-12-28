# Independent ordinary native qualification; the original source/ABI stay frozen.
.DEFAULT_GOAL := test-bitmap-weight-and-native
WEIGHT_AND_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PYTHON ?= python3
WEIGHT_AND_OUTPUT ?=
WEIGHT_AND_CORE_COMPILER ?=
WEIGHT_AND_DISJOINT_COMPILER_DIR ?=

.PHONY: prepare-bitmap-weight-and-output check-bitmap-weight-and-native-source \
 test-bitmap-weight-and-original-source test-bitmap-weight-and-adapter-source \
 build-bitmap-weight-and-native run-bitmap-weight-and-native \
 verify-bitmap-weight-and-native test-bitmap-weight-and-native

prepare-bitmap-weight-and-output:
	@test -n "$(WEIGHT_AND_OUTPUT)" || { echo "Set WEIGHT_AND_OUTPUT to a fresh absolute directory outside the checkout" >&2; exit 2; }
	$(PYTHON) -I -S -B -c 'from pathlib import Path; import sys; p=Path(sys.argv[1]); r=Path(sys.argv[2]).resolve(); assert p.is_absolute() and not p.exists() and not p.resolve().is_relative_to(r); p.mkdir(parents=True,exist_ok=False)' "$(WEIGHT_AND_OUTPUT)" "$(WEIGHT_AND_ROOT)"

check-bitmap-weight-and-native-source: prepare-bitmap-weight-and-output
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tools/author_linux_bitmap_weight_and_native_v1.py" --root "$(WEIGHT_AND_ROOT)" --output "$(WEIGHT_AND_OUTPUT)/source-derivation.json"

test-bitmap-weight-and-original-source: check-bitmap-weight-and-native-source
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tests/test_linux_bitmap_weight_and_v1.py" --output "$(WEIGHT_AND_OUTPUT)/original-source"

test-bitmap-weight-and-adapter-source: test-bitmap-weight-and-original-source
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tests/test_linux_bitmap_weight_and_native_cases_v1.py" --output "$(WEIGHT_AND_OUTPUT)/adapter-source"

build-bitmap-weight-and-native: test-bitmap-weight-and-adapter-source
	@test -n "$(WEIGHT_AND_CORE_COMPILER)" -a -n "$(WEIGHT_AND_DISJOINT_COMPILER_DIR)" || { echo "Set the qualified core compiler file and disjoint compiler directory" >&2; exit 2; }
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tests/linux_bitmap_weight_and_native_v1.py" build --component bitmap_weight_and --core-compiler "$(WEIGHT_AND_CORE_COMPILER)" --disjoint-compiler-dir "$(WEIGHT_AND_DISJOINT_COMPILER_DIR)" --output "$(WEIGHT_AND_OUTPUT)/build"

run-bitmap-weight-and-native: build-bitmap-weight-and-native
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tests/linux_bitmap_weight_and_native_v1.py" run --build-report "$(WEIGHT_AND_OUTPUT)/build/report.json" --output "$(WEIGHT_AND_OUTPUT)/host"

verify-bitmap-weight-and-native: run-bitmap-weight-and-native
	$(PYTHON) -I -S -B "$(WEIGHT_AND_ROOT)/tests/linux_bitmap_weight_and_native_v1.py" verify --report "$(WEIGHT_AND_OUTPUT)/host/report.json" --output "$(WEIGHT_AND_OUTPUT)/saved"

test-bitmap-weight-and-native: verify-bitmap-weight-and-native
