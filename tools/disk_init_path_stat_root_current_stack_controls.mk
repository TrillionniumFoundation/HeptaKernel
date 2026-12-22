PYTHON ?= python3
PATH_STAT_ROOT_CURRENT_IMAGE_REPORT ?=
PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT ?=
PATH_STAT_ROOT_STACK_CONTROLS_OUTPUT ?=
PATH_STAT_ROOT_STACK_CONTROLS_SAVED_REPORT ?=

.PHONY: test-disk-init-path-stat-root-current-stack-controls-source \
	test-disk-init-path-stat-root-current-syscall-stack \
	test-disk-init-path-stat-root-current-fault-stack \
	verify-disk-init-path-stat-root-current-stack-controls

test-disk-init-path-stat-root-current-stack-controls-source:
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls_support.py -v

define path_stat_root_stack_controls
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_IMAGE_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)),,$(error Set PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT))
	$(if $(strip $(PATH_STAT_ROOT_STACK_CONTROLS_OUTPUT)),,$(error Set PATH_STAT_ROOT_STACK_CONTROLS_OUTPUT to a fresh directory))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls.py \
		--profile $(1) --image-report "$(PATH_STAT_ROOT_CURRENT_IMAGE_REPORT)" \
		--transport-report "$(PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT)" \
		--output "$(PATH_STAT_ROOT_STACK_CONTROLS_OUTPUT)"
endef

test-disk-init-path-stat-root-current-syscall-stack:
	$(call path_stat_root_stack_controls,syscall)

test-disk-init-path-stat-root-current-fault-stack:
	$(call path_stat_root_stack_controls,fault)

verify-disk-init-path-stat-root-current-stack-controls:
	$(if $(strip $(PATH_STAT_ROOT_STACK_CONTROLS_SAVED_REPORT)),,$(error Set PATH_STAT_ROOT_STACK_CONTROLS_SAVED_REPORT))
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls.py \
		--verify-only "$(PATH_STAT_ROOT_STACK_CONTROLS_SAVED_REPORT)"
