# Explicit owned-pio qualification of the current102 image.
DISK_INIT_GETCWD_OWNED_CURRENT_PIO_OUTPUT ?= build/disk-init-getcwd-owned-current-pio
DISK_INIT_GETCWD_OWNED_CURRENT_PIO_REPORT ?=

.PHONY: test-disk-init-getcwd-owned-current-pio verify-disk-init-getcwd-owned-current-pio
test-disk-init-getcwd-owned-current-pio:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT to the explicit current image report))
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT to the matching transport report))
	$(if $(strip $(QEMU_BINARY)),,$(error Set QEMU_BINARY to the qualified actual QEMU binary))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_pio_runtime.py \
	  --image-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)" \
	  --transport-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" \
	  --output "$(DISK_INIT_GETCWD_OWNED_CURRENT_PIO_OUTPUT)"

verify-disk-init-getcwd-owned-current-pio:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_PIO_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_PIO_REPORT to the completed pio guest report))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_pio_runtime.py \
	  --verify-only "$(DISK_INIT_GETCWD_OWNED_CURRENT_PIO_REPORT)"
