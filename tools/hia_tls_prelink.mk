# Native admission of original ordinary/TLS objects; explicit producer inputs.
HEPTA_TLSCALL_COMPILER ?= .toolchain/tlscall-compiler/compiler-rebuilt-2
HEPTA_KERNEL_TLS_COMPILER ?= .toolchain/kernel-tls-compiler/compiler-3
NATIVE_HIA_TLS_PRELINK_OUTPUT ?= build/native-hia-tls-prelink

.PHONY: test-native-hia-tls-prelink
test-native-hia-tls-prelink: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_tls_prelink.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --ordinary-compiler "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)/compiler-rebuilt-2" \
	  --tlscall-compiler "$(HEPTA_TLSCALL_COMPILER)" \
	  --tls-compiler "$(HEPTA_KERNEL_TLS_COMPILER)" \
	  --output "$(NATIVE_HIA_TLS_PRELINK_OUTPUT)"
