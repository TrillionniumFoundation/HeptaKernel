# SPDX-License-Identifier: GPL-2.0-only
# Complete ordinary-native qualifications and saved-only replay entry points.
HIA_BITMAP_NATIVE_PYTHON ?= /usr/bin/python3
HIA_BITMAP_NATIVE_WORK ?= $(abspath build/linux-bitmap-native-v2)
HIA_BITMAP_CORE_COMPILER ?=
HIA_BITMAP_DISJOINT_DIR ?=
HIA_BITMAP_REPLAY_REPORT ?=
HIA_BITMAP_REPLAY_WORK ?= $(HIA_BITMAP_NATIVE_WORK)/saved

HIA_BITMAP_NATIVE_COMPONENTS := bitmap-word-access-v1 bitmap-parse-v1 bitmap-weight-from-v1 bitmap-weighted-binary-v1 bitmap-copy-tail-v1 bitmap-parselist-v1 bitmap-region-v1 bitmap-remap-v1 bitmap-bulk-dynamic-v2 bitmap-binary-dynamic-v2 bitmap-relations-dynamic-v1 bitmap-complement-dynamic-v2
HIA_BITMAP_QUALIFY_TARGETS := $(addprefix qualify-linux-,$(HIA_BITMAP_NATIVE_COMPONENTS))
HIA_BITMAP_REPLAY_TARGETS := $(addprefix replay-linux-,$(HIA_BITMAP_NATIVE_COMPONENTS))

.PHONY: qualify-linux-bitmap-v2 $(HIA_BITMAP_QUALIFY_TARGETS) $(HIA_BITMAP_REPLAY_TARGETS)

qualify-linux-bitmap-v2: $(HIA_BITMAP_QUALIFY_TARGETS)

$(HIA_BITMAP_QUALIFY_TARGETS): qualify-linux-%:
	$(if $(strip $(HIA_BITMAP_CORE_COMPILER)),,$(error Set HIA_BITMAP_CORE_COMPILER to the qualified Core compiler))
	$(if $(strip $(HIA_BITMAP_DISJOINT_DIR)),,$(error Set HIA_BITMAP_DISJOINT_DIR to the qualified disjoint tool directory))
	mkdir -p "$(HIA_BITMAP_NATIVE_WORK)"
	mkdir "$(HIA_BITMAP_NATIVE_WORK)/$*"
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tools/author_linux_$(subst -,_,$*).py
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_cases.py
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(if $(filter bitmap-word-access-v1,$*),bitmap_value_v1,$(subst -,_,$*))_reference.py
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --build --core-compiler "$(HIA_BITMAP_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_BITMAP_DISJOINT_DIR)" --output "$(HIA_BITMAP_NATIVE_WORK)/$*/build"
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --run "$(HIA_BITMAP_NATIVE_WORK)/$*/build/report.json" --output "$(HIA_BITMAP_NATIVE_WORK)/$*/native"
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_BITMAP_NATIVE_WORK)/$*/native/report.json" --output "$(HIA_BITMAP_NATIVE_WORK)/$*/replay"

$(HIA_BITMAP_REPLAY_TARGETS): replay-linux-%:
	$(if $(strip $(HIA_BITMAP_REPLAY_REPORT)),,$(error Set HIA_BITMAP_REPLAY_REPORT to the original native report))
	"$(HIA_BITMAP_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_BITMAP_REPLAY_REPORT)" --output "$(HIA_BITMAP_REPLAY_WORK)/$*"
