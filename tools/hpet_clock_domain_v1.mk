# Ordinary immutable clock-domain and sample bridge qualification.
# Hardware authority, boot generation issuance and runtime transport are separate.
HPET_CLOCK_DOMAIN_V1_OUTPUT ?= build/hpet-clock-domain-v1
HPET_CLOCK_DOMAIN_V1_REPORT ?= $(HPET_CLOCK_DOMAIN_V1_OUTPUT)/report.json
HPET_CLOCK_DOMAIN_V1_SAVED_OUTPUT ?= $(HPET_CLOCK_DOMAIN_V1_OUTPUT)-saved

.PHONY: qualify-hpet-clock-domain-v1 replay-hpet-clock-domain-v1 verify-hpet-clock-domain-saved-v1

qualify-hpet-clock-domain-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_clock_domain_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(HPET_CLOCK_DOMAIN_V1_OUTPUT)"

# Saved targets have no qualification prerequisite.
replay-hpet-clock-domain-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_clock_domain_v1.py --verify-only "$(HPET_CLOCK_DOMAIN_V1_REPORT)"

verify-hpet-clock-domain-saved-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_clock_domain_v1.py --saved-checks "$(HPET_CLOCK_DOMAIN_V1_REPORT)" --output "$(HPET_CLOCK_DOMAIN_V1_SAVED_OUTPUT)"
