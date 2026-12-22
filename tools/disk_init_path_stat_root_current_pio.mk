PYTHON ?= python3
# Explicit current103 pio cohort; never builds or selects its prerequisite.
PATH_STAT_ROOT_CURRENT_PIO_IMAGE_REPORT ?=
PATH_STAT_ROOT_CURRENT_PIO_TRANSPORT_REPORT ?=
PATH_STAT_ROOT_CURRENT_PIO_QEMU ?=
PATH_STAT_ROOT_CURRENT_PIO_QEMU_BINARY ?=
PATH_STAT_ROOT_CURRENT_PIO_OUTPUT ?=
PATH_STAT_ROOT_CURRENT_PIO_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-pio-source \
	test-disk-init-path-stat-root-current-pio-runtime \
	verify-disk-init-path-stat-root-current-pio-runtime

test-disk-init-path-stat-root-current-pio-source:
	$(PYTHON) -I -S -B tools/author_disk_init_path_stat_root_current_pio.py --check
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_pio_runtime_support.py -v

test-disk-init-path-stat-root-current-pio-runtime:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_QEMU)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_QEMU))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_QEMU_BINARY)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_QEMU_BINARY))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_OUTPUT)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_pio_runtime.py \
		--image-report "$(PATH_STAT_ROOT_CURRENT_PIO_IMAGE_REPORT)" \
		--transport-report "$(PATH_STAT_ROOT_CURRENT_PIO_TRANSPORT_REPORT)" \
		--qemu "$(PATH_STAT_ROOT_CURRENT_PIO_QEMU)" \
		--qemu-binary "$(PATH_STAT_ROOT_CURRENT_PIO_QEMU_BINARY)" \
		--output "$(PATH_STAT_ROOT_CURRENT_PIO_OUTPUT)"

verify-disk-init-path-stat-root-current-pio-runtime:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_PIO_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_PIO_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_pio_runtime.py \
		--verify-only "$(PATH_STAT_ROOT_CURRENT_PIO_SAVED_REPORT)"
