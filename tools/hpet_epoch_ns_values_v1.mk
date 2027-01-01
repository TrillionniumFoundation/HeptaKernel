# Exact fixed-epoch HPET cycle-to-nanosecond numerical qualification.
# Hardware sampling, protected clock ownership and runtime transport are separate.
HPET_EPOCH_NS_VALUES_V1_OUTPUT ?= build/hpet-epoch-ns-values-v1
HPET_EPOCH_NS_VALUES_V1_REPORT ?= $(HPET_EPOCH_NS_VALUES_V1_OUTPUT)/report.json
HPET_EPOCH_NS_VALUES_V1_SAVED_OUTPUT ?= $(HPET_EPOCH_NS_VALUES_V1_OUTPUT)-saved

.PHONY: qualify-hpet-epoch-ns-values-v1 replay-hpet-epoch-ns-values-v1 verify-hpet-epoch-ns-values-saved-v1

qualify-hpet-epoch-ns-values-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_epoch_ns_values_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(HPET_EPOCH_NS_VALUES_V1_OUTPUT)"

# Saved targets have no qualification prerequisite.
replay-hpet-epoch-ns-values-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_epoch_ns_values_v1.py --verify-only "$(HPET_EPOCH_NS_VALUES_V1_REPORT)"

verify-hpet-epoch-ns-values-saved-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_hpet_epoch_ns_values_v1.py --saved-checks "$(HPET_EPOCH_NS_VALUES_V1_REPORT)" --output "$(HPET_EPOCH_NS_VALUES_V1_SAVED_OUTPUT)"
