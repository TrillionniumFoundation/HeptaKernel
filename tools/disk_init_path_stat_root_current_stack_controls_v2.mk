PYTHON ?= python3
PATH_STAT_ROOT_CURRENT_IMAGE_REPORT ?=
PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT ?=
PATH_STAT_ROOT_STACK_V2_PROFILE ?=
PATH_STAT_ROOT_STACK_V2_OUTPUT ?=
PATH_STAT_ROOT_STACK_V2_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-stack-controls-v2-source \
        test-disk-init-path-stat-root-current-stack-controls-v2 \
        verify-disk-init-path-stat-root-current-stack-controls-v2

test-disk-init-path-stat-root-current-stack-controls-v2-source:
	$(PYTHON) -I -S -B tools/author_disk_init_path_stat_root_current_stack_controls_v2.py --check
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls_v2_support.py -v

test-disk-init-path-stat-root-current-stack-controls-v2:
	$(if $(strip $(PATH_STAT_ROOT_STACK_V2_PROFILE)),,$(error Set PATH_STAT_ROOT_STACK_V2_PROFILE to syscall or fault))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_STACK_V2_OUTPUT)),,$(error Set PATH_STAT_ROOT_STACK_V2_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls_v2.py \
		--profile "$(PATH_STAT_ROOT_STACK_V2_PROFILE)" \
		--image-report "$(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)" \
		--transport-report "$(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)" \
		--output "$(PATH_STAT_ROOT_STACK_V2_OUTPUT)"

verify-disk-init-path-stat-root-current-stack-controls-v2:
	$(if $(strip $(PATH_STAT_ROOT_STACK_V2_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_STACK_V2_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls_v2.py \
		--verify-only "$(PATH_STAT_ROOT_STACK_V2_SAVED_REPORT)"
