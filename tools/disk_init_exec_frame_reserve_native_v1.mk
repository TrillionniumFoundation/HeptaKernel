# SPDX-License-Identifier: GPL-2.0-only
HIA_EXEC_FRAME_NATIVE_PYTHON ?= python3
HIA_EXEC_FRAME_NATIVE_STATIC_BUILD ?=
HIA_EXEC_FRAME_NATIVE_SOURCE_EVIDENCE ?=
HIA_EXEC_FRAME_NATIVE_SOURCE_MANIFEST ?= validation/exec-frame-reserve-cfg-fix-v1-20261231/manifest.json
HIA_EXEC_FRAME_NATIVE_OUTPUT ?=
HIA_EXEC_FRAME_NATIVE_TIMEOUT ?= 120s

.PHONY: native-disk-init-exec-frame-reserve-v1
native-disk-init-exec-frame-reserve-v1:
	@test -n "$(HIA_EXEC_FRAME_NATIVE_STATIC_BUILD)" || { echo 'Set HIA_EXEC_FRAME_NATIVE_STATIC_BUILD to restored attempt-05/build'; exit 1; }
	@test -n "$(HIA_EXEC_FRAME_NATIVE_SOURCE_EVIDENCE)" || { echo 'Set HIA_EXEC_FRAME_NATIVE_SOURCE_EVIDENCE to the restored source capsule'; exit 1; }
	@test -n "$(HIA_EXEC_FRAME_NATIVE_OUTPUT)" || { echo 'Set HIA_EXEC_FRAME_NATIVE_OUTPUT to a fresh directory outside the source tree'; exit 1; }
	timeout --signal=KILL "$(HIA_EXEC_FRAME_NATIVE_TIMEOUT)" \
	  "$(HIA_EXEC_FRAME_NATIVE_PYTHON)" -I -S -B \
	  tests/test_disk_init_exec_frame_reserve_native_v1.py \
	  --static-build "$(HIA_EXEC_FRAME_NATIVE_STATIC_BUILD)" \
	  --source-evidence "$(HIA_EXEC_FRAME_NATIVE_SOURCE_EVIDENCE)" \
	  --source-manifest "$(HIA_EXEC_FRAME_NATIVE_SOURCE_MANIFEST)" \
	  --output "$(HIA_EXEC_FRAME_NATIVE_OUTPUT)"
