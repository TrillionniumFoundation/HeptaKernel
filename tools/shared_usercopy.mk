# Ordinary planning over a stable shared ownership snapshot.
DISK_INIT_SHARED_USERCOPY_HOST_OUTPUT ?= build/shared-usercopy-host

.PHONY: test-native-disk-init-shared-usercopy-plan
test-native-disk-init-shared-usercopy-plan:
	$(PYTHON) -B tests/test_disk_init_shared_usercopy_plan.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_SHARED_USERCOPY_HOST_OUTPUT)"

# Public shared-v2 service; both reports must bind the exact matching providers.
DISK_INIT_SHARED_USERCOPY_PLAN_BUILD_REPORT ?= $(DISK_INIT_SHARED_USERCOPY_HOST_OUTPUT)/native/report.json
DISK_INIT_SHARED_USERCOPY_TRANSFER_BUILD_REPORT ?= build/shared-usercopy-transfer/report.json
DISK_INIT_SHARED_USERCOPY_SERVICE_BUILD_OUTPUT ?= build/shared-usercopy-service
DISK_INIT_SHARED_USERCOPY_SERVICE_HOST_OUTPUT ?= build/shared-usercopy-service-host

.PHONY: build-native-disk-init-shared-usercopy-service test-native-disk-init-shared-usercopy-service verify-native-disk-init-shared-usercopy-service
build-native-disk-init-shared-usercopy-service:
	$(PYTHON) -I -S -B tools/author_disk_init_shared_usercopy_plan_service_v1.py --check
	$(PYTHON) -I -S -B tests/disk_init_shared_usercopy_plan_service_v1_build_support.py \
	  --plan-build-report "$(DISK_INIT_SHARED_USERCOPY_PLAN_BUILD_REPORT)" \
	  --transfer-build-report "$(DISK_INIT_SHARED_USERCOPY_TRANSFER_BUILD_REPORT)" \
	  --output "$(DISK_INIT_SHARED_USERCOPY_SERVICE_BUILD_OUTPUT)"

test-native-disk-init-shared-usercopy-service:
	$(PYTHON) -I -S -B tests/test_disk_init_shared_usercopy_plan_service_v1.py \
	  --build-report "$(DISK_INIT_SHARED_USERCOPY_SERVICE_BUILD_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_SHARED_USERCOPY_SERVICE_HOST_OUTPUT)"

verify-native-disk-init-shared-usercopy-service:
	$(PYTHON) -I -S -B tests/test_disk_init_shared_usercopy_plan_service_v1_saved.py \
	  --report "$(DISK_INIT_SHARED_USERCOPY_SERVICE_HOST_OUTPUT)/report.json" --controls
