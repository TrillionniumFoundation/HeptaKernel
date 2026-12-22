# Unlinked privileged transition; actual two-root guest remains separate.
DIRECTORY327_OWNER_V2_ALIAS_KERNEL ?= .toolchain/kernel-compiler
DIRECTORY327_OWNER_V2_ALIAS_OUTPUT ?= build/directory-workspace327-owner-v2-alias-retire
.PHONY: test-directory-workspace327-owner-v2-alias-retire-source test-directory-workspace327-owner-v2-alias-retire-compile test-directory-workspace327-owner-v2-alias-retire-saved
test-directory-workspace327-owner-v2-alias-retire-source:
	python3 -I -S -B tests/test_directory_workspace327_owner_v2_alias_retire_source.py -v
test-directory-workspace327-owner-v2-alias-retire-compile:
	python3 -I -S -B tests/directory_workspace327_owner_v2_alias_retire_build_support.py --kernel-compiler-dir "$(DIRECTORY327_OWNER_V2_ALIAS_KERNEL)" --output "$(DIRECTORY327_OWNER_V2_ALIAS_OUTPUT)"
test-directory-workspace327-owner-v2-alias-retire-saved:
	python3 -I -S -B tests/directory_workspace327_owner_v2_alias_retire_build_support.py --verify-report "$(DIRECTORY327_OWNER_V2_ALIAS_OUTPUT)/report.json"
