# Standalone gate for the independent native memory-policy snapshot.
PYTHON ?= python3
VM_POLICY_COMPILER ?= .toolchain/link-disjoint-compiler/compiler-rebuilt-2
VM_POLICY_OUTPUT ?= build/native-linux-vm-commit-policy-v1
.PHONY: test-native-linux-vm-commit-policy
test-native-linux-vm-commit-policy:
	$(PYTHON) -I -B tests/test_linux_vm_commit_policy_v1_native.py \
	  --compiler "$(VM_POLICY_COMPILER)" --output "$(VM_POLICY_OUTPUT)"
