# Ordinary planning over a stable shared ownership snapshot.
DISK_INIT_SHARED_USERCOPY_HOST_OUTPUT ?= build/shared-usercopy-host

.PHONY: test-native-disk-init-shared-usercopy-plan
test-native-disk-init-shared-usercopy-plan:
	$(PYTHON) -B tests/test_disk_init_shared_usercopy_plan.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_SHARED_USERCOPY_HOST_OUTPUT)"
