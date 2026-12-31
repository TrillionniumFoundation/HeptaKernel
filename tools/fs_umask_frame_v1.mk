# SPDX-License-Identifier: GPL-2.0-only
FS_UMASK_FRAME_V1_PYTHON ?= python3
FS_UMASK_FRAME_V1_OUTPUT ?= build/fs-umask-frame-v1

.PHONY: check-fs-umask-frame-v1 test-fs-umask-frame-v1-model test-native-fs-umask-frame-v1
check-fs-umask-frame-v1:
	$(FS_UMASK_FRAME_V1_PYTHON) -I -S -B tools/author_fs_umask_frame_v1.py --check

test-fs-umask-frame-v1-model: check-fs-umask-frame-v1
	$(FS_UMASK_FRAME_V1_PYTHON) -I -S -B tests/test_fs_umask_frame_v1.py --output "$(FS_UMASK_FRAME_V1_OUTPUT)/model.json"

test-native-fs-umask-frame-v1: check-fs-umask-frame-v1
	$(if $(strip $(HEPTA_COMPILER)),,$(error Set HEPTA_COMPILER to the locked Core compiler))
	$(if $(strip $(HEPTA_LINK_DISJOINT_COMPILER_DIR)),,$(error Set HEPTA_LINK_DISJOINT_COMPILER_DIR to the qualified disjoint compiler))
	$(FS_UMASK_FRAME_V1_PYTHON) -I -S -B tests/fs_umask_frame_v1_build_support.py --core-compiler "$(HEPTA_COMPILER)" --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" --output "$(FS_UMASK_FRAME_V1_OUTPUT)/build"
	$(FS_UMASK_FRAME_V1_PYTHON) -I -S -B tests/test_fs_umask_frame_v1.py --native-report "$(FS_UMASK_FRAME_V1_OUTPUT)/build/report.json" --output "$(FS_UMASK_FRAME_V1_OUTPUT)/execution.json"
