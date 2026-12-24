# Standalone opt-in native default-domain mmap owner proposal/validate gate.
PYTHON ?= python3
OWNER_CORE_COMPILER ?= .toolchain/hepta/native-compiler-rebuilt-2
OWNER_DISJOINT_DIR ?= .toolchain/link-disjoint-compiler
OWNER_VIEWS_DIR ?= .toolchain/link-views-compiler
OWNER_OUTPUT ?= build/native-linux-x86-anon-owner-mmap-v2
OWNER_REFERENCE_REPORT ?=
.PHONY: test-native-linux-x86-anon-owner-mmap
test-native-linux-x86-anon-owner-mmap:
	$(PYTHON) -I -B tests/test_linux_x86_anon_owner_mmap_v2_native.py \
	  --core-compiler "$(OWNER_CORE_COMPILER)" --disjoint-dir "$(OWNER_DISJOINT_DIR)" \
	  --views-dir "$(OWNER_VIEWS_DIR)" --output "$(OWNER_OUTPUT)" \
	  $(if $(OWNER_REFERENCE_REPORT),--reference "$(OWNER_REFERENCE_REPORT)",)
