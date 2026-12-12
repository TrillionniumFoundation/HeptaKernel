# Isolated exact-terminal VM profile; ordinary view gates remain unchanged.
HEPTA_VM_VIEWS_UPSTREAM_ROOT ?= .toolchain/hepta
HEPTA_VM_VIEWS_COMPILER_DIR ?= .toolchain/vm-views-compiler
VM_VIEWS_TOOLCHAIN_TEST_OUTPUT ?= build/vm-views-toolchain

.PHONY: bootstrap-hia-vm-views test-vm-views-toolchain
bootstrap-hia-vm-views:
	$(PYTHON) -B tools/bootstrap_hia_vm_views.py \
	  --root "$(HEPTA_VM_VIEWS_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(HEPTA_VM_VIEWS_COMPILER_DIR)"

test-vm-views-toolchain:
	$(PYTHON) -B tests/test_hia_vm_views.py \
	  --compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(VM_VIEWS_TOOLCHAIN_TEST_OUTPUT)"
