# Explicit 102-object candidate; the default 101-object runtime keeps its API.
DISK_INIT_GETCWD_OWNED_CURRENT_OUTPUT ?= build/disk-init-getcwd-owned-current
DISK_INIT_GETCWD_OWNED_CURRENT_REPORT ?=
DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT ?=
DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT ?=
DISK_INIT_GETCWD_OWNED_CURRENT_TEST_OUTPUT ?= build/disk-init-getcwd-owned-current-test
DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT ?=

.PHONY: disk-init-getcwd-owned-current
ifneq ($(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_REPORT)),)
disk-init-getcwd-owned-current:
	$(PYTHON) -I -S -B tools/ensure_disk_init_getcwd_owned_current.py \
	  --runtime-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_REPORT)"
else
disk-init-getcwd-owned-current:
	$(PYTHON) -I -S -B tools/ensure_disk_init_getcwd_owned_current.py \
	  $(EXT2_VFS_BRIDGE_COMPILERS) \
	  --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" \
	  --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" \
	  --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" \
	  --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" \
	  --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_GETCWD_OWNED_CURRENT_OUTPUT)"
endif

.PHONY: test-disk-init-getcwd-owned-current verify-disk-init-getcwd-owned-current
test-disk-init-getcwd-owned-current:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT to the explicit current image report))
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT to the matching transport report))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_runtime.py \
	  --image-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)" \
	  --transport-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" \
	  --output "$(DISK_INIT_GETCWD_OWNED_CURRENT_TEST_OUTPUT)"

verify-disk-init-getcwd-owned-current:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT to the completed ordinary guest report))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_runtime.py \
	  --verify-only "$(DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT)"
