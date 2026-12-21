# Explicit native HIA uname component and offline contracts.
UNAME64_CORE_COMPILER ?=
UNAME64_DISJOINT_COMPILER ?=
UNAME64_NATIVE_OUTPUT ?= build/native-uname64
UNAME64_NATIVE_REPORT ?=

.PHONY: test-uname64-contract test-native-uname64 verify-native-uname64
test-uname64-contract:
	$(PYTHON) -I -S -B tools/author_x86_uname64.py --check
	$(PYTHON) -I -S -B tests/test_uname64_contract.py
	$(PYTHON) -I -S -B tests/test_x86_uname64.py

test-native-uname64:
	$(if $(strip $(UNAME64_CORE_COMPILER)),,$(error Set UNAME64_CORE_COMPILER to the pinned core compiler path))
	$(if $(strip $(UNAME64_DISJOINT_COMPILER)),,$(error Set UNAME64_DISJOINT_COMPILER to the qualified disjoint compiler path))
	$(PYTHON) -I -S -B tests/test_x86_uname64.py --native \
	  --compiler "$(UNAME64_CORE_COMPILER)" --disjoint-compiler "$(UNAME64_DISJOINT_COMPILER)" \
	  --output "$(UNAME64_NATIVE_OUTPUT)"

verify-native-uname64:
	$(if $(strip $(UNAME64_NATIVE_REPORT)),,$(error Set UNAME64_NATIVE_REPORT to the completed native component report))
	$(PYTHON) -I -S -B tests/test_x86_uname64.py --native --verify-only --report "$(UNAME64_NATIVE_REPORT)"
