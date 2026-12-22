# Separate eight-object claim + retirement graph; no default adoption.
DIRECTORY327_CLAIM_RETIREMENT_CORE ?= .toolchain/core-compiler/native-compiler-rebuilt-2
DIRECTORY327_CLAIM_RETIREMENT_VIEWS ?= .toolchain/views-compiler
DIRECTORY327_CLAIM_RETIREMENT_DISJOINT ?= .toolchain/disjoint-compiler
DIRECTORY327_CLAIM_RETIREMENT_OUTPUT ?= build/directory-workspace327-claim-retirement-native
DIRECTORY327_CLAIM_RETIREMENT_SAVED_OUTPUT ?= build/directory-workspace327-claim-retirement-saved
DIRECTORY327_CLAIM_RETIREMENT_AUDIT_OUTPUT ?= build/directory-workspace327-claim-retirement-source-audit

.PHONY: test-directory-workspace327-claim-retirement-source test-directory-workspace327-claim-retirement-source-audit test-directory-workspace327-claim-retirement-native test-directory-workspace327-claim-retirement-saved

test-directory-workspace327-claim-retirement-source:
	python3 -I -S -B tests/test_directory_workspace327_claim_retirement_source.py -v

test-directory-workspace327-claim-retirement-source-audit:
	python3 -I -S -B tests/directory_workspace327_claim_retirement_source_audit.py --output "$(DIRECTORY327_CLAIM_RETIREMENT_AUDIT_OUTPUT)"

test-directory-workspace327-claim-retirement-native:
	python3 -I -S -B tests/test_directory_workspace327_claim_retirement.py --core-compiler "$(DIRECTORY327_CLAIM_RETIREMENT_CORE)" --views-compiler-dir "$(DIRECTORY327_CLAIM_RETIREMENT_VIEWS)" --disjoint-compiler-dir "$(DIRECTORY327_CLAIM_RETIREMENT_DISJOINT)" --output "$(DIRECTORY327_CLAIM_RETIREMENT_OUTPUT)"

test-directory-workspace327-claim-retirement-saved:
	python3 -I -S -B tests/test_directory_workspace327_claim_retirement.py --verify-only "$(DIRECTORY327_CLAIM_RETIREMENT_OUTPUT)/report.json" --output "$(DIRECTORY327_CLAIM_RETIREMENT_SAVED_OUTPUT)"
