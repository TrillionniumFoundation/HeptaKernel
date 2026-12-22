PYTHON ?= python3
# Explicit current103 consumers; image construction is a separate verified gate.
PATH_STAT_ROOT_CURRENT_IMAGE_REPORT ?=
PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT ?=
PATH_STAT_ROOT_CURRENT_QEMU ?=
PATH_STAT_ROOT_CURRENT_QEMU_BINARY ?=
PATH_STAT_ROOT_CURRENT_OUTPUT ?=
PATH_STAT_ROOT_CURRENT_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-source \
	test-disk-init-path-stat-root-current-root-runtime \
	test-disk-init-path-stat-root-current-metadata-runtime \
	test-disk-init-path-stat-root-current-owned-paths-runtime \
	verify-disk-init-path-stat-root-current-runtime

test-disk-init-path-stat-root-current-source:
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_runtime_support.py -v

define path_stat_root_current_run
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_QEMU)),,$(error Set PATH_STAT_ROOT_CURRENT_QEMU))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_QEMU_BINARY)),,$(error Set PATH_STAT_ROOT_CURRENT_QEMU_BINARY))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OUTPUT)),,$(error Set PATH_STAT_ROOT_CURRENT_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_runtime.py \
		--profile $(1) --image-report "$(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)" \
		--transport-report "$(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)" \
		--qemu "$(PATH_STAT_ROOT_CURRENT_QEMU)" --qemu-binary "$(PATH_STAT_ROOT_CURRENT_QEMU_BINARY)" \
		--output "$(PATH_STAT_ROOT_CURRENT_OUTPUT)"
endef

test-disk-init-path-stat-root-current-root-runtime:
	$(call path_stat_root_current_run,root)

test-disk-init-path-stat-root-current-metadata-runtime:
	$(call path_stat_root_current_run,metadata)

test-disk-init-path-stat-root-current-owned-paths-runtime:
	$(call path_stat_root_current_run,owned-paths)

verify-disk-init-path-stat-root-current-runtime:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_runtime.py \
		--verify-only "$(PATH_STAT_ROOT_CURRENT_SAVED_REPORT)"
