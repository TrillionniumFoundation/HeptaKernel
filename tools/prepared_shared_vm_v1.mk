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
