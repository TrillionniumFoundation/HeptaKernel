# SPDX-License-Identifier: GPL-2.0-only
# Complete CRC original-C campaigns and saved-evidence replay.
HIA_CRC_NATIVE_PYTHON ?= /usr/bin/python3
HIA_CRC_NATIVE_WORK ?= $(abspath build/linux-crc-native-v1)
HIA_CRC_CORE_COMPILER ?=
HIA_CRC_DISJOINT_DIR ?=
HIA_CRC_REPLAY_REPORT ?=
HIA_CRC_REPLAY_WORK ?= $(HIA_CRC_NATIVE_WORK)/saved

HIA_CRC_NATIVE_COMPONENTS := crc8-v1 crc16-v1
HIA_CRC_QUALIFY_TARGETS := $(addprefix qualify-linux-,$(HIA_CRC_NATIVE_COMPONENTS))
HIA_CRC_REPLAY_TARGETS := $(addprefix replay-linux-,$(HIA_CRC_NATIVE_COMPONENTS))

.PHONY: qualify-linux-crc-v1 $(HIA_CRC_QUALIFY_TARGETS) $(HIA_CRC_REPLAY_TARGETS)

qualify-linux-crc-v1: $(HIA_CRC_QUALIFY_TARGETS)

$(HIA_CRC_QUALIFY_TARGETS): qualify-linux-%:
	$(if $(strip $(HIA_CRC_CORE_COMPILER)),,$(error Set HIA_CRC_CORE_COMPILER to the qualified Core compiler))
	$(if $(strip $(HIA_CRC_DISJOINT_DIR)),,$(error Set HIA_CRC_DISJOINT_DIR to the qualified disjoint tool directory))
	mkdir -p "$(HIA_CRC_NATIVE_WORK)"
	mkdir "$(HIA_CRC_NATIVE_WORK)/$*"
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tools/author_linux_$(subst -,_,$*).py
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_cases.py
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_reference.py
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --build --core-compiler "$(HIA_CRC_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_CRC_DISJOINT_DIR)" --output "$(HIA_CRC_NATIVE_WORK)/$*/build"
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --run "$(HIA_CRC_NATIVE_WORK)/$*/build/report.json" --output "$(HIA_CRC_NATIVE_WORK)/$*/native"
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_CRC_NATIVE_WORK)/$*/native/report.json" --output "$(HIA_CRC_NATIVE_WORK)/$*/replay"

$(HIA_CRC_REPLAY_TARGETS): replay-linux-%:
	$(if $(strip $(HIA_CRC_REPLAY_REPORT)),,$(error Set HIA_CRC_REPLAY_REPORT to the original native report))
	"$(HIA_CRC_NATIVE_PYTHON)" -I -S -B tests/test_linux_$(subst -,_,$*)_native.py --replay "$(HIA_CRC_REPLAY_REPORT)" --output "$(HIA_CRC_REPLAY_WORK)/$*"
