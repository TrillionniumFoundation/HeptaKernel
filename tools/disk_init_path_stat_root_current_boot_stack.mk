PYTHON ?= python3
PATH_STAT_ROOT_BOOT_CONTROLS_OUTPUT ?=
PATH_STAT_ROOT_BOOT_CONTROLS_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-boot-stack-source \
	test-disk-init-path-stat-root-current-boot-stack \
	verify-disk-init-path-stat-root-current-boot-stack

test-disk-init-path-stat-root-current-boot-stack-source:
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_boot_stack_support.py -v

test-disk-init-path-stat-root-current-boot-stack:
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_BOOT_CONTROLS_OUTPUT)),,$(error Set PATH_STAT_ROOT_BOOT_CONTROLS_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_boot_stack.py \
	  --image-report "$(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)" \
	  --transport-report "$(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)" \
	  --output "$(PATH_STAT_ROOT_BOOT_CONTROLS_OUTPUT)"

verify-disk-init-path-stat-root-current-boot-stack:
	$(if $(strip $(PATH_STAT_ROOT_BOOT_CONTROLS_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_BOOT_CONTROLS_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_boot_stack.py \
	  --verify-only "$(PATH_STAT_ROOT_BOOT_CONTROLS_SAVED_REPORT)"
