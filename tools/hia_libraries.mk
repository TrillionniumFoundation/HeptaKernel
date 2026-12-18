# Fixed ordinary HIA library objects. No default kernel or guest dependency.
PYTHON ?= python3
HIA_LIBRARY_COMPILER ?=
HIA_LIBRARY_COMPILER_SHA256 ?=
HIA_LIBRARY_OUTPUT ?= build/hia-libraries
HIA_LIBRARY_COMPONENTS ?= all
.PHONY: hia-libraries hia-library-list
hia-libraries: export HIA_LIBRARY_COMPILER := $(HIA_LIBRARY_COMPILER)
hia-libraries: export HIA_LIBRARY_COMPILER_SHA256 := $(HIA_LIBRARY_COMPILER_SHA256)
hia-libraries: export HIA_LIBRARY_OUTPUT := $(HIA_LIBRARY_OUTPUT)
hia-libraries: export HIA_LIBRARY_COMPONENTS := $(HIA_LIBRARY_COMPONENTS)
hia-libraries:
	$(PYTHON) -I -S -B tools/build_hia_libraries.py \
		--compiler "$$HIA_LIBRARY_COMPILER" \
		--compiler-sha256 "$$HIA_LIBRARY_COMPILER_SHA256" \
		--output "$$HIA_LIBRARY_OUTPUT" \
		--components "$$HIA_LIBRARY_COMPONENTS"

hia-library-list:
	$(PYTHON) -I -S -B tools/build_hia_libraries.py --list
