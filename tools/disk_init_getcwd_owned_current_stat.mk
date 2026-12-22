# Explicit metadata or owned-path qualification of the current102 image.
DISK_INIT_GETCWD_OWNED_CURRENT_STAT_PROFILE ?= metadata
DISK_INIT_GETCWD_OWNED_CURRENT_STAT_OUTPUT ?= build/disk-init-getcwd-owned-current-stat-$(DISK_INIT_GETCWD_OWNED_CURRENT_STAT_PROFILE)
DISK_INIT_GETCWD_OWNED_CURRENT_STAT_REPORT ?=

.PHONY: test-disk-init-getcwd-owned-current-stat verify-disk-init-getcwd-owned-current-stat
test-disk-init-getcwd-owned-current-stat:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT to the explicit current image report))
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT to the matching transport report))
	$(if $(strip $(QEMU_BINARY)),,$(error Set QEMU_BINARY to the qualified actual QEMU binary))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_stat_runtime.py \
	  --image-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT)" \
	  --transport-report "$(DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" \
	  --profile "$(DISK_INIT_GETCWD_OWNED_CURRENT_STAT_PROFILE)" \
	  --output "$(DISK_INIT_GETCWD_OWNED_CURRENT_STAT_OUTPUT)"

verify-disk-init-getcwd-owned-current-stat:
	$(if $(strip $(DISK_INIT_GETCWD_OWNED_CURRENT_STAT_REPORT)),,$(error Set DISK_INIT_GETCWD_OWNED_CURRENT_STAT_REPORT to the completed stat guest report))
	$(PYTHON) -I -S -B tests/test_disk_init_getcwd_owned_current_stat_runtime.py \
	  --verify-only "$(DISK_INIT_GETCWD_OWNED_CURRENT_STAT_REPORT)"
