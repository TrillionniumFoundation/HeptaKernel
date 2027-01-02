# Prepared shared ownership behind the existing VM-frame service ABI.
PREPARED_SHARED_VM_SOURCE_REPORT ?= build/prepared-shared-vm-frame-source.json
PREPARED_SHARED_VM_NATIVE_OUTPUT ?= build/prepared-shared-vm-frame-native

.PHONY: test-prepared-shared-vm-frame-source test-prepared-shared-vm-boot-binding build-prepared-shared-vm-frame

test-prepared-shared-vm-frame-source:
	$(PYTHON) -I -S -B tools/author_disk_init_prepared_shared_vm_frame_v1.py --check
	$(PYTHON) -I -S -B tools/author_disk_init_prepared_shared_vm_boot_v1.py --check
	mkdir -p "$(dir $(PREPARED_SHARED_VM_SOURCE_REPORT))"
	$(PYTHON) -I -S -B tests/test_disk_init_prepared_shared_vm_frame_v1_source.py \
	  --output "$(PREPARED_SHARED_VM_SOURCE_REPORT)"

test-prepared-shared-vm-boot-binding:
	$(PYTHON) -I -S -B tests/test_disk_init_prepared_shared_vm_boot_binding_v1.py

build-prepared-shared-vm-frame:
	$(PYTHON) -I -S -B tests/disk_init_prepared_shared_vm_frame_v1_build_support.py \
	  --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --output "$(PREPARED_SHARED_VM_NATIVE_OUTPUT)"

# Link the retained providers and the compiled public frame as one component.
PREPARED_SHARED_VM_COLD_COMPONENT_REPORT ?= build/prepared-anon-start-component/report.json
PREPARED_SHARED_VM_RETAINED105_MANIFEST ?= build/retained-runtime105/manifest.json
PREPARED_SHARED_VM_COMPONENT_OUTPUT ?= build/prepared-shared-vm-component

.PHONY: check-prepared-shared-vm-component verify-prepared-shared-vm-component
check-prepared-shared-vm-component:
	$(PYTHON) -I -S -B tools/check_disk_init_prepared_shared_vm_frame_stack_v1.py \
	  --cold-component-report "$(PREPARED_SHARED_VM_COLD_COMPONENT_REPORT)" \
	  --frame-report "$(PREPARED_SHARED_VM_NATIVE_OUTPUT)/report.json" \
	  --retained105-manifest "$(PREPARED_SHARED_VM_RETAINED105_MANIFEST)" \
	  --output "$(PREPARED_SHARED_VM_COMPONENT_OUTPUT)"

verify-prepared-shared-vm-component:
	$(PYTHON) -I -S -B tools/check_disk_init_prepared_shared_vm_frame_stack_v1.py \
	  --verify-report "$(PREPARED_SHARED_VM_COMPONENT_OUTPUT)/report.json"

# Read and validate an existing completed host campaign without loading its ELF.
PREPARED_SHARED_VM_HOST_REPORT ?= build/prepared-shared-vm-frame-host/report.json
.PHONY: verify-prepared-shared-vm-frame-host
verify-prepared-shared-vm-frame-host:
	$(PYTHON) -I -S -B tests/test_disk_init_prepared_shared_vm_frame_v1_native.py \
	  --verify-report "$(PREPARED_SHARED_VM_HOST_REPORT)"

# A new publisher artifact for the production split copy window.
PREPARED_BRK_PUBLISH_NATIVE_OUTPUT ?= build/prepared-brk-publish-native
PREPARED_BRK_COPY_GEOMETRY_REPORT ?= build/prepared-brk-copy-geometry.json
.PHONY: test-prepared-brk-publish-source build-prepared-brk-publish verify-prepared-brk-publish
test-prepared-brk-publish-source:
	$(PYTHON) -I -S -B tools/author_disk_init_prepared_brk_publish_v1.py
	$(PYTHON) -I -S -B tests/test_disk_init_prepared_brk_publish_v1.py
	$(PYTHON) -I -S -B tests/test_disk_init_prepared_brk_copy_geometry_reference_v1.py \
	  --output "$(PREPARED_BRK_COPY_GEOMETRY_REPORT)"

build-prepared-brk-publish:
	$(PYTHON) -I -S -B tests/disk_init_prepared_brk_publish_v1_build_support.py \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(PREPARED_BRK_PUBLISH_NATIVE_OUTPUT)"

verify-prepared-brk-publish:
	$(PYTHON) -I -S -B tests/disk_init_prepared_brk_publish_v1_build_support.py \
	  --verify-report "$(PREPARED_BRK_PUBLISH_NATIVE_OUTPUT)/report.json"
