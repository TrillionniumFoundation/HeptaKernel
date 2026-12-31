# SPDX-License-Identifier: GPL-2.0-only
HIA_EXEC_CONTINUE_PYTHON ?= python3
HIA_EXEC_CONTINUE_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
HIA_EXEC_CONTINUE_OUTPUT ?=
HIA_EXEC_CONTINUE_CALLBACK_LIBRARY ?=

.PHONY: native-disk-init-exec-prepare-continue-v1
native-disk-init-exec-prepare-continue-v1:
	@test -n "$(HIA_EXEC_CONTINUE_COMPILER_DIR)" || { echo 'Set HIA_EXEC_CONTINUE_COMPILER_DIR'; exit 1; }
	@test -n "$(HIA_EXEC_CONTINUE_OUTPUT)" || { echo 'Set HIA_EXEC_CONTINUE_OUTPUT to a fresh directory outside the source tree'; exit 1; }
	"$(HIA_EXEC_CONTINUE_PYTHON)" -I -S -B tools/build_disk_init_exec_prepare_continue_v1.py \
	  --compiler-dir "$(HIA_EXEC_CONTINUE_COMPILER_DIR)" \
	  --output "$(HIA_EXEC_CONTINUE_OUTPUT)/build"
	"$(HIA_EXEC_CONTINUE_PYTHON)" -I -S -B tests/test_disk_init_exec_prepare_continue_v1.py \
	  --library "$(HIA_EXEC_CONTINUE_OUTPUT)/build/exec-prepare-continue.so" \
	  --output "$(HIA_EXEC_CONTINUE_OUTPUT)/native" \
	  $(if $(strip $(HIA_EXEC_CONTINUE_CALLBACK_LIBRARY)),--callback-library "$(HIA_EXEC_CONTINUE_CALLBACK_LIBRARY)",)
