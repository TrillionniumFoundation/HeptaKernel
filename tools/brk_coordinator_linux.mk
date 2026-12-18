# Compare existing qualified HIA traces with the pinned Linux reference.
# These targets intentionally have no native-build or HIA-guest prerequisites.
DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT ?= $(DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT)/report.json
DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE ?=
DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT ?= build/brk-coordinator-linux
DISK_INIT_BRK_COORDINATOR_LINUX_REPORT ?= $(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT)/report.json

.PHONY: test-linux-brk-coordinator verify-linux-brk-coordinator

test-linux-brk-coordinator:
	@test -n "$(strip $(DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE))" || { echo 'Set DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE to the qualified pinned Linux reference report.' >&2; exit 2; }
	@test -f "$(DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE)" && test -r "$(DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE)" || { echo 'DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE must name a readable report file.' >&2; exit 2; }
	@test -n "$(strip $(DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT))" || { echo 'Set DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT to the existing qualified HIA guest report.' >&2; exit 2; }
	@test -f "$(DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT)" && test -r "$(DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT)" || { echo 'DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT must name a readable report file; run the HIA campaign separately.' >&2; exit 2; }
	@test -n "$(strip $(QEMU))" || { echo 'Set QEMU to the absolute path of the qualified launcher or binary.' >&2; exit 2; }
	@test -f "$(QEMU)" && test -x "$(QEMU)" || { echo 'QEMU must name the existing qualified executable by path.' >&2; exit 2; }
	@test -n "$(strip $(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT))" || { echo 'Set DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT to a new output directory.' >&2; exit 2; }
	@test ! -e "$(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT)" && test ! -L "$(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT)" || { echo 'DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT already exists; choose a new directory or use verify-linux-brk-coordinator.' >&2; exit 2; }
	$(PYTHON) -I -S -B tests/linux_brk_coordinator_history_reference.py \
	  --hia-report "$(DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT)" \
	  --linux-reference "$(DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE)" \
	  --qemu "$(QEMU)" --output "$(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT)"

# The saved report binds its original HIA/reference sources, tools and artifacts.
verify-linux-brk-coordinator:
	@test -n "$(strip $(DISK_INIT_BRK_COORDINATOR_LINUX_REPORT))" || { echo 'Set DISK_INIT_BRK_COORDINATOR_LINUX_REPORT to the saved Linux comparison report.' >&2; exit 2; }
	@test -f "$(DISK_INIT_BRK_COORDINATOR_LINUX_REPORT)" && test -r "$(DISK_INIT_BRK_COORDINATOR_LINUX_REPORT)" || { echo 'DISK_INIT_BRK_COORDINATOR_LINUX_REPORT must name a readable saved report file.' >&2; exit 2; }
	$(PYTHON) -I -S -B tests/linux_brk_coordinator_history_reference.py \
	  --verify-saved "$(DISK_INIT_BRK_COORDINATOR_LINUX_REPORT)"
