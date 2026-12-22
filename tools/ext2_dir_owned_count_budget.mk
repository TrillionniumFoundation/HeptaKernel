# Bounded count component; real CPL3/terminal execution is a separate guest gate.
EXT2_DIR_COUNT_BUDGET_PYTHON ?= python3
EXT2_DIR_COUNT_BUDGET_USER_VIEWS_COMPILER_DIR ?= build/hia-user-views-bootstrap
EXT2_DIR_COUNT_BUDGET_OUTPUT ?= build/native-ext2-dir-owned-count-budget
EXT2_DIR_COUNT_BUDGET_CONTROLS ?= build/ext2-dir-owned-count-budget-controls.json

.PHONY: ext2-dir-owned-count-budget-check ext2-dir-owned-count-budget-controls native-ext2-dir-owned-count-budget native-ext2-dir-owned-count-budget-verify
ext2-dir-owned-count-budget-check:
	$(EXT2_DIR_COUNT_BUDGET_PYTHON) -I -S -B tools/author_ext2_dir_owned_count_budget.py
ext2-dir-owned-count-budget-controls:
	$(EXT2_DIR_COUNT_BUDGET_PYTHON) -I -S -B tests/test_ext2_dir_owned_count_budget.py --report "$(EXT2_DIR_COUNT_BUDGET_CONTROLS)"
native-ext2-dir-owned-count-budget:
	$(EXT2_DIR_COUNT_BUDGET_PYTHON) -I -S -B tests/ext2_dir_owned_count_budget_build_support.py --user-views-compiler-dir "$(EXT2_DIR_COUNT_BUDGET_USER_VIEWS_COMPILER_DIR)" --output "$(EXT2_DIR_COUNT_BUDGET_OUTPUT)"
native-ext2-dir-owned-count-budget-verify:
	$(EXT2_DIR_COUNT_BUDGET_PYTHON) -I -S -B tests/ext2_dir_owned_count_budget_build_support.py --verify-report "$(EXT2_DIR_COUNT_BUDGET_OUTPUT)/report.json"
