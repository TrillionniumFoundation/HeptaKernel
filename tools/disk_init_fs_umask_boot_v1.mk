# Standalone native gate for the ordinary once-only boot fs-mask initializer.
PYTHON ?= python3
FS_UMASK_BOOT_V1_PYTHON ?= $(PYTHON)
FS_UMASK_BOOT_V1_OUTPUT ?= build/disk-init-fs-umask-boot-v1
FS_UMASK_BOOT_V1_CORE_COMPILER ?= $(HEPTA_COMPILER)
FS_UMASK_BOOT_V1_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)

.PHONY: check-source-disk-init-fs-umask-boot-v1 test-native-disk-init-fs-umask-boot-v1

check-source-disk-init-fs-umask-boot-v1:
	$(FS_UMASK_BOOT_V1_PYTHON) -I -S -B tools/author_disk_init_fs_umask_boot_v1.py --check

test-native-disk-init-fs-umask-boot-v1:
	$(if $(strip $(FS_UMASK_BOOT_V1_CORE_COMPILER)),,$(error Set FS_UMASK_BOOT_V1_CORE_COMPILER to the locked core compiler))
	$(if $(strip $(FS_UMASK_BOOT_V1_DISJOINT_COMPILER_DIR)),,$(error Set FS_UMASK_BOOT_V1_DISJOINT_COMPILER_DIR to the qualified disjoint compiler directory))
	$(FS_UMASK_BOOT_V1_PYTHON) -I -S -B tests/disk_init_fs_umask_boot_v1_build_support.py \
	  --core-compiler "$(FS_UMASK_BOOT_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(FS_UMASK_BOOT_V1_DISJOINT_COMPILER_DIR)" \
	  --output "$(FS_UMASK_BOOT_V1_OUTPUT)/build"
	$(FS_UMASK_BOOT_V1_PYTHON) -I -S -B tests/test_disk_init_fs_umask_boot_v1.py \
	  --build-report "$(FS_UMASK_BOOT_V1_OUTPUT)/build/report.json" \
	  --output "$(FS_UMASK_BOOT_V1_OUTPUT)/host"
