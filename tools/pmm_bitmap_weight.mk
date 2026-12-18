# Exact saved-object qualification; choose a fresh output directory for each invocation.
PMM_BITMAP_WEIGHT_OUTPUT ?= build/$@

.PHONY: test-pmm-bitmap-weight prepare-pmm-bitmap-weight

test-pmm-bitmap-weight:
	$(PYTHON) -I -S -B tools/run_pmm_bitmap_weight.py \
		--output "$(PMM_BITMAP_WEIGHT_OUTPUT)"

prepare-pmm-bitmap-weight:
	$(PYTHON) -I -S -B tools/run_pmm_bitmap_weight.py \
		--output "$(PMM_BITMAP_WEIGHT_OUTPUT)" --prepare-only
