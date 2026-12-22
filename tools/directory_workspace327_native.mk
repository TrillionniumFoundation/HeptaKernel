# Independent 327-page ordinary workspace graph; no default or privileged adoption.
DIRECTORY_WORKSPACE327_PYTHON ?= python3
DIRECTORY_WORKSPACE327_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
DIRECTORY_WORKSPACE327_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
DIRECTORY_WORKSPACE327_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
DIRECTORY_WORKSPACE327_OUTPUT ?= build/native-directory-workspace327
DIRECTORY_WORKSPACE327_SAVED_OUTPUT ?= build/native-directory-workspace327-saved

.PHONY: native-directory-workspace327-source native-directory-workspace327 native-directory-workspace327-verify
native-directory-workspace327-source:
	$(DIRECTORY_WORKSPACE327_PYTHON) -I -S -B tests/test_directory_workspace327_source.py -v
native-directory-workspace327:
	$(DIRECTORY_WORKSPACE327_PYTHON) -I -S -B tests/test_directory_workspace327.py --core-compiler "$(DIRECTORY_WORKSPACE327_CORE_COMPILER)" --views-compiler-dir "$(DIRECTORY_WORKSPACE327_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(DIRECTORY_WORKSPACE327_DISJOINT_COMPILER_DIR)" --output "$(DIRECTORY_WORKSPACE327_OUTPUT)"
native-directory-workspace327-verify:
	$(DIRECTORY_WORKSPACE327_PYTHON) -I -S -B tests/test_directory_workspace327.py --verify-only "$(DIRECTORY_WORKSPACE327_OUTPUT)/report.json" --output "$(DIRECTORY_WORKSPACE327_SAVED_OUTPUT)"

