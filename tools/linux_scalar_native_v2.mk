# SPDX-License-Identifier: GPL-2.0-only
# Complete scalar original-C campaigns and saved-evidence replay.
HIA_SCALAR_NATIVE_PYTHON ?= /usr/bin/python3
HIA_SCALAR_NATIVE_WORK ?= $(abspath build/linux-scalar-native-v2)
HIA_SCALAR_CORE_COMPILER ?=
HIA_SCALAR_DISJOINT_DIR ?=
HIA_SCALAR_REPLAY_REPORT ?=
HIA_SCALAR_REPLAY_WORK ?= $(HIA_SCALAR_NATIVE_WORK)/saved

HIA_SCALAR_NATIVE_COMPONENTS := reciprocal-scale-v2 int-sqrt-v2 hweight-v2 gcd-v2 lcm-v2
HIA_SCALAR_QUALIFY_TARGETS := $(addprefix qualify-linux-,$(HIA_SCALAR_NATIVE_COMPONENTS))
HIA_SCALAR_REPLAY_TARGETS := $(addprefix replay-linux-,$(HIA_SCALAR_NATIVE_COMPONENTS))

.PHONY: qualify-linux-scalar-v2 $(HIA_SCALAR_QUALIFY_TARGETS) $(HIA_SCALAR_REPLAY_TARGETS)

qualify-linux-scalar-v2: $(HIA_SCALAR_QUALIFY_TARGETS)

$(HIA_SCALAR_QUALIFY_TARGETS): qualify-linux-%:
	$(if $(strip $(HIA_SCALAR_CORE_COMPILER)),,$(error Set HIA_SCALAR_CORE_COMPILER to the qualified Core compiler))
	$(if $(strip $(HIA_SCALAR_DISJOINT_DIR)),,$(error Set HIA_SCALAR_DISJOINT_DIR to the qualified disjoint tool directory))
	mkdir -p "$(HIA_SCALAR_NATIVE_WORK)"
	mkdir "$(HIA_SCALAR_NATIVE_WORK)/$*"
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tools/author_linux_$(subst -,_,$*).py
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_cases.py
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_reference.py
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --build --core-compiler "$(HIA_SCALAR_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_SCALAR_DISJOINT_DIR)" --output "$(HIA_SCALAR_NATIVE_WORK)/$*/build"
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --run "$(HIA_SCALAR_NATIVE_WORK)/$*/build/report.json" --output "$(HIA_SCALAR_NATIVE_WORK)/$*/native"
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_SCALAR_NATIVE_WORK)/$*/native/report.json" --output "$(HIA_SCALAR_NATIVE_WORK)/$*/replay"

$(HIA_SCALAR_REPLAY_TARGETS): replay-linux-%:
	$(if $(strip $(HIA_SCALAR_REPLAY_REPORT)),,$(error Set HIA_SCALAR_REPLAY_REPORT to the original native report))
	"$(HIA_SCALAR_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_SCALAR_REPLAY_REPORT)" --output "$(HIA_SCALAR_REPLAY_WORK)/$*"
