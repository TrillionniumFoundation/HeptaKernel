# SPDX-License-Identifier: GPL-2.0-only
# Real wait4-blocked peer and current-task PIT retention; explicit fixed guest.
PYTHON ?= python3
TLS_PIT_WAIT_GUEST_OUTPUT ?= build/tls-taskpair-pit-wait-v4-guest
TLS_PIT_WAIT_GUEST_REPORT ?= $(TLS_PIT_WAIT_GUEST_OUTPUT)/report.json
TLS_PIT_WAIT_GUEST_BINDING_RECEIPT ?= $(TLS_PIT_WAIT_GUEST_OUTPUT)-producer-binding.json
TLS_PIT_WAIT_GUEST_NATIVE_REPORT ?=
TLS_PIT_WAIT_GUEST_TRANSPORT_REPORT ?=
TLS_PIT_WAIT_GUEST_AUTHORITY_REPORT ?=
TLS_PIT_WAIT_GUEST_TRANSFER_REPORT ?=
TLS_PIT_WAIT_GUEST_ZERO_TLS_REPORT ?=
TLS_PIT_WAIT_GUEST_QEMU ?=
TLS_PIT_WAIT_GUEST_QEMU_BINARY ?=

tls_pit_wait_guest_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified input path))

.PHONY: check-tls-taskpair-pit-wait-v4-guest-source test-tls-taskpair-pit-wait-v4-guest verify-tls-taskpair-pit-wait-v4-guest-saved tls-taskpair-pit-wait-v4-guest-all

check-tls-taskpair-pit-wait-v4-guest-source:
	$(PYTHON) -I -S -B tools/author_tls_taskpair_pit_wait_v4_guest.py --check
	$(PYTHON) -I -S -B tools/author_default_task_tls_authority_pit_v3.py --check
	$(PYTHON) -I -S -B tools/author_tls_taskpair_transfer_pit_v3.py --check
	$(PYTHON) -I -S -B tools/author_default_task_irq_observe.py --check
	$(PYTHON) -I -S -B tests/test_irq_switch_toolchain.py

# The unchanged prerequisite verifiers admit their own exact compiler releases.
# The guest runner uses all six declared cases on both pc and q35. No --case
# or --board override is forwarded by this reproducible full-campaign target.
test-tls-taskpair-pit-wait-v4-guest:
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_NATIVE_REPORT)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_TRANSPORT_REPORT)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_AUTHORITY_REPORT)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_TRANSFER_REPORT)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_ZERO_TLS_REPORT)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_QEMU)
	$(call tls_pit_wait_guest_require,TLS_PIT_WAIT_GUEST_QEMU_BINARY)
	$(PYTHON) -I -S -B tests/test_tls_taskpair_pit_wait_v4_guest.py \
		--native-report "$(TLS_PIT_WAIT_GUEST_NATIVE_REPORT)" \
		--transport-report "$(TLS_PIT_WAIT_GUEST_TRANSPORT_REPORT)" \
		--authority-report "$(TLS_PIT_WAIT_GUEST_AUTHORITY_REPORT)" \
		--transfer-report "$(TLS_PIT_WAIT_GUEST_TRANSFER_REPORT)" \
		--pit-guest-report "$(TLS_PIT_WAIT_GUEST_ZERO_TLS_REPORT)" \
		--qemu "$(TLS_PIT_WAIT_GUEST_QEMU)" --qemu-binary "$(TLS_PIT_WAIT_GUEST_QEMU_BINARY)" \
		--output "$(TLS_PIT_WAIT_GUEST_OUTPUT)"

# Rereads every frozen input, original prerequisite, image, CPU trace and full
# observation. It executes no guest and calls no native subject or gate again.
verify-tls-taskpair-pit-wait-v4-guest-saved:
	$(PYTHON) -I -S -B tests/tls_taskpair_pit_producer_binding.py \
		--report "$(TLS_PIT_WAIT_GUEST_REPORT)" \
		--output "$(TLS_PIT_WAIT_GUEST_BINDING_RECEIPT)"

# Ordered even under make -j; prerequisite recovery/build is a separate task.
tls-taskpair-pit-wait-v4-guest-all:
	+$(MAKE) -f tools/tls_taskpair_pit_wait_v4_guest.mk check-tls-taskpair-pit-wait-v4-guest-source
	+$(MAKE) -f tools/tls_taskpair_pit_wait_v4_guest.mk test-tls-taskpair-pit-wait-v4-guest
	+$(MAKE) -f tools/tls_taskpair_pit_wait_v4_guest.mk verify-tls-taskpair-pit-wait-v4-guest-saved
