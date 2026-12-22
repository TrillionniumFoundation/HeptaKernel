# SPDX-License-Identifier: GPL-2.0-only
# Actual per-task callback observation and selected pending-syscall completion.
PYTHON ?= python3
TLS_CALLBACK_RETURN_V5_GUEST_OUTPUT ?= build/tls-taskpair-callback-return-v5-guest
TLS_CALLBACK_RETURN_V5_GUEST_REPORT ?= $(TLS_CALLBACK_RETURN_V5_GUEST_OUTPUT)/report.json
TLS_CALLBACK_RETURN_V5_GUEST_NATIVE_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_TRANSPORT_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_AUTHORITY_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_TRANSFER_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_ZERO_TLS_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_OBSERVE_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_WAIT_GUEST_REPORT ?=
TLS_CALLBACK_RETURN_V5_GUEST_QEMU ?=
TLS_CALLBACK_RETURN_V5_GUEST_QEMU_BINARY ?=

tls_callback_return_v5_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified input path))

.PHONY: check-tls-taskpair-callback-return-v5-guest-source test-tls-taskpair-callback-return-v5-guest verify-tls-taskpair-callback-return-v5-guest-saved tls-taskpair-callback-return-v5-guest-all

check-tls-taskpair-callback-return-v5-guest-source:
	$(PYTHON) -I -S -B tools/author_tls_taskpair_callback_return_v5_guest.py --check
	$(PYTHON) -I -S -B tools/author_default_task_callback_tls_v4.py --check
	+$(MAKE) -f tools/tls_taskpair_pit_wait_v4_guest.mk check-tls-taskpair-pit-wait-v4-guest-source

# All eight producer/predecessor reports retain their original strict gates.
# Compiler recovery and prerequisite native builds are separate operations.
# This target forwards every declared case on PC and Q35, with no subset flags.
test-tls-taskpair-callback-return-v5-guest:
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_NATIVE_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_TRANSPORT_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_AUTHORITY_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_TRANSFER_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_ZERO_TLS_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_OBSERVE_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_WAIT_GUEST_REPORT)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_QEMU)
	$(call tls_callback_return_v5_require,TLS_CALLBACK_RETURN_V5_GUEST_QEMU_BINARY)
	$(PYTHON) -I -S -B tests/test_tls_taskpair_callback_return_v5_guest.py \
		--native-report "$(TLS_CALLBACK_RETURN_V5_GUEST_NATIVE_REPORT)" \
		--transport-report "$(TLS_CALLBACK_RETURN_V5_GUEST_TRANSPORT_REPORT)" \
		--authority-report "$(TLS_CALLBACK_RETURN_V5_GUEST_AUTHORITY_REPORT)" \
		--transfer-report "$(TLS_CALLBACK_RETURN_V5_GUEST_TRANSFER_REPORT)" \
		--pit-guest-report "$(TLS_CALLBACK_RETURN_V5_GUEST_ZERO_TLS_REPORT)" \
		--callback-report "$(TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_REPORT)" \
		--callback-observe-report "$(TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_OBSERVE_REPORT)" \
		--wait-guest-report "$(TLS_CALLBACK_RETURN_V5_GUEST_WAIT_GUEST_REPORT)" \
		--qemu "$(TLS_CALLBACK_RETURN_V5_GUEST_QEMU)" \
		--qemu-binary "$(TLS_CALLBACK_RETURN_V5_GUEST_QEMU_BINARY)" \
		--output "$(TLS_CALLBACK_RETURN_V5_GUEST_OUTPUT)"

# This version's original verifier includes exact qualified role/order checks,
# both ELF forms, full observations and all seven cases on both boards.
# It executes no new compiler, native subject or guest.
verify-tls-taskpair-callback-return-v5-guest-saved:
	$(PYTHON) -I -S -B tests/test_tls_taskpair_callback_return_v5_guest.py \
		--verify "$(TLS_CALLBACK_RETURN_V5_GUEST_REPORT)"

# Explicit recursion keeps these stages ordered even when invoked with make -j.
tls-taskpair-callback-return-v5-guest-all:
	+$(MAKE) -f tools/tls_taskpair_callback_return_v5_guest.mk check-tls-taskpair-callback-return-v5-guest-source
	+$(MAKE) -f tools/tls_taskpair_callback_return_v5_guest.mk test-tls-taskpair-callback-return-v5-guest
	+$(MAKE) -f tools/tls_taskpair_callback_return_v5_guest.mk verify-tls-taskpair-callback-return-v5-guest-saved
