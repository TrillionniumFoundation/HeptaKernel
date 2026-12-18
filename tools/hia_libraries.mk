# Fixed ordinary HIA library objects. No default kernel or guest dependency.
PYTHON ?= python3
HIA_LIBRARY_COMPILER ?=
HIA_LIBRARY_COMPILER_SHA256 ?=
HIA_LIBRARY_OUTPUT ?= build/hia-libraries
HIA_LIBRARY_COMPONENTS ?= all
HIA_LIBRARY_MANIFEST ?= compatibility/hia-library-components.json
.PHONY: hia-libraries hia-library-list
hia-libraries hia-library-list: export HIA_LIBRARY_MANIFEST := $(HIA_LIBRARY_MANIFEST)
hia-libraries: export HIA_LIBRARY_COMPILER := $(HIA_LIBRARY_COMPILER)
hia-libraries: export HIA_LIBRARY_COMPILER_SHA256 := $(HIA_LIBRARY_COMPILER_SHA256)
hia-libraries: export HIA_LIBRARY_OUTPUT := $(HIA_LIBRARY_OUTPUT)
hia-libraries: export HIA_LIBRARY_COMPONENTS := $(HIA_LIBRARY_COMPONENTS)
hia-libraries:
	$(PYTHON) -I -S -B tools/build_hia_libraries.py \
		--manifest "$$HIA_LIBRARY_MANIFEST" \
		--compiler "$$HIA_LIBRARY_COMPILER" \
		--compiler-sha256 "$$HIA_LIBRARY_COMPILER_SHA256" \
		--output "$$HIA_LIBRARY_OUTPUT" \
		--components "$$HIA_LIBRARY_COMPONENTS"

hia-library-list:
	$(PYTHON) -I -S -B tools/build_hia_libraries.py \
		--manifest "$$HIA_LIBRARY_MANIFEST" --list
