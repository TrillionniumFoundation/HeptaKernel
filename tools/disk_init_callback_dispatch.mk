# Ordinary callback dispatch requires only the locked Core and disjoint producers.
DISK_INIT_CALLBACK_DISPATCH_OUTPUT ?= build/disk-init-callback-dispatch-component
DISK_INIT_CALLBACK_DISPATCH_TEST_OUTPUT ?= build/disk-init-callback-dispatch-host

.PHONY: disk-init-callback-dispatch test-native-disk-init-callback-dispatch
disk-init-callback-dispatch:
	$(PYTHON) -I -S -B tests/disk_init_callback_dispatch_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_CALLBACK_DISPATCH_OUTPUT)"

test-native-disk-init-callback-dispatch: disk-init-callback-dispatch
	$(PYTHON) -I -S -B tests/test_disk_init_callback_dispatch.py \
	  --native-report "$(DISK_INIT_CALLBACK_DISPATCH_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_CALLBACK_DISPATCH_TEST_OUTPUT)"
