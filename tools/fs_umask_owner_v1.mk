# Separate source, model and native gates for the private owner protocol.
PYTHON ?= python3
FS_UMASK_OWNER_V1_PYTHON ?= $(PYTHON)
FS_UMASK_OWNER_V1_OUTPUT ?= build/fs-umask-owner-v1
FS_UMASK_OWNER_V1_MODEL_OUTPUT ?= $(FS_UMASK_OWNER_V1_OUTPUT)/model
FS_UMASK_OWNER_V1_CORE_COMPILER ?= $(HEPTA_COMPILER)
FS_UMASK_OWNER_V1_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)

.PHONY: check-source-fs-umask-owner-v1 test-model-fs-umask-owner-v1 test-native-fs-umask-owner-v1

check-source-fs-umask-owner-v1:
	$(FS_UMASK_OWNER_V1_PYTHON) -I -S -B tools/author_fs_umask_owner_v1.py --check

test-model-fs-umask-owner-v1:
	$(FS_UMASK_OWNER_V1_PYTHON) -I -S -B tests/test_fs_umask_owner_v1.py --output "$(FS_UMASK_OWNER_V1_MODEL_OUTPUT)"

test-native-fs-umask-owner-v1:
	$(if $(strip $(FS_UMASK_OWNER_V1_CORE_COMPILER)),,$(error Set FS_UMASK_OWNER_V1_CORE_COMPILER to the locked core compiler))
	$(if $(strip $(FS_UMASK_OWNER_V1_DISJOINT_COMPILER_DIR)),,$(error Set FS_UMASK_OWNER_V1_DISJOINT_COMPILER_DIR to the qualified disjoint compiler directory))
	$(FS_UMASK_OWNER_V1_PYTHON) -I -S -B tests/fs_umask_owner_v1_build_support.py \
	  --core-compiler "$(FS_UMASK_OWNER_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(FS_UMASK_OWNER_V1_DISJOINT_COMPILER_DIR)" \
	  --output "$(FS_UMASK_OWNER_V1_OUTPUT)/build"
	$(FS_UMASK_OWNER_V1_PYTHON) -I -S -B tests/test_fs_umask_owner_v1.py \
	  --build-report "$(FS_UMASK_OWNER_V1_OUTPUT)/build/report.json" \
	  --output "$(FS_UMASK_OWNER_V1_OUTPUT)/host"
