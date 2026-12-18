# Dedicated linked PMM checker; existing PMM/COW targets keep their original objects.
PMM_FIND_BIT_COMPILER ?= $(HEPTA_LINK_VIEWS_COMPILER_DIR)/compiler-rebuilt-2
PMM_FIND_BIT_CC ?= gcc-14
# An indirect reference avoids GNU Make's recursive-command exception to -n.
PMM_FIND_BIT_MAKE ?= $(MAKE)
# A completed output is retained. Override this variable to choose another fresh directory.
PMM_FIND_BIT_OUTPUT ?= build/$@

.PHONY: pmm-bitmap-find-bit test-pmm-bitmap-find-bit
pmm-bitmap-find-bit:
	$(PYTHON) -I -S -B tools/build_pmm_bitmap_find_bit.py \
	  --compiler "$(PMM_FIND_BIT_COMPILER)" --cc "$(PMM_FIND_BIT_CC)" --make "$(PMM_FIND_BIT_MAKE)" \
	  $(foreach file,$(MAKEFILE_LIST),--makefile "$(file)") \
	  --output "$(PMM_FIND_BIT_OUTPUT)" --mode build

test-pmm-bitmap-find-bit:
	$(PYTHON) -I -S -B tools/build_pmm_bitmap_find_bit.py \
	  --compiler "$(PMM_FIND_BIT_COMPILER)" --cc "$(PMM_FIND_BIT_CC)" --make "$(PMM_FIND_BIT_MAKE)" \
	  $(foreach file,$(MAKEFILE_LIST),--makefile "$(file)") \
	  --output "$(PMM_FIND_BIT_OUTPUT)" --mode test
