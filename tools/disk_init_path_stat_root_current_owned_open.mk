PYTHON ?= python3
# Explicit current103 owned-open cohort; never builds or selects its prerequisite.
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_IMAGE_REPORT ?=
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_TRANSPORT_REPORT ?=
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU ?=
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU_BINARY ?=
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_OUTPUT ?=
PATH_STAT_ROOT_CURRENT_OWNED_OPEN_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-owned-open-source \
	test-disk-init-path-stat-root-current-owned-open-runtime \
	verify-disk-init-path-stat-root-current-owned-open-runtime

test-disk-init-path-stat-root-current-owned-open-source:
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_owned_open_runtime_support.py -v

test-disk-init-path-stat-root-current-owned-open-runtime:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU_BINARY)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU_BINARY))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_OUTPUT)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_owned_open_runtime.py \
		--image-report "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_IMAGE_REPORT)" \
		--transport-report "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_TRANSPORT_REPORT)" \
		--qemu "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU)" \
		--qemu-binary "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_QEMU_BINARY)" \
		--output "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_OUTPUT)"

verify-disk-init-path-stat-root-current-owned-open-runtime:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_OWNED_OPEN_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_owned_open_runtime.py \
		--verify-only "$(PATH_STAT_ROOT_CURRENT_OWNED_OPEN_SAVED_REPORT)"
