# Explicit read-only-media campaign for the already verified current102 image.
DISK_INIT_GETCWD_OWNED_CURRENT_READONLY_OUTPUT ?= build/disk-init-getcwd-owned-current-readonly

.PHONY: test-disk-init-getcwd-owned-current-readonly
test-disk-init-getcwd-owned-current-readonly:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT to the explicit current image report))
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT to the matching transport report))
	$(if $(strip $(QEMU_BINARY)),,$(error Set QEMU_BINARY to the qualified actual QEMU binary))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_runtime.py \
	  --image-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)" \
	  --transport-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" \
	  --readonly-media \
	  --output "$(DISK_INIT_GETCWD_OWNED_CURRENT_READONLY_OUTPUT)"
