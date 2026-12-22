# Two distinct successor objects; each retains its native profile and metadata.
PATH_STAT_ROOT_SUCCESSOR_OUTPUT ?= build/path-stat-root-successor-native
PATH_STAT_ROOT_SUCCESSOR_REPORT ?=

.PHONY: test-path-stat-root-successor-source build-native-path-stat-root-successor verify-native-path-stat-root-successor
test-path-stat-root-successor-source:
	$(PYTHON) -I -S -B tools/author_disk_init_path_stat_root_successor.py --check
	$(PYTHON) -I -S -B tests/test_disk_init_path_stat_root_successor_author.py

build-native-path-stat-root-successor: test-path-stat-root-successor-source
	$(PYTHON) -I -S -B tests/disk_init_path_stat_root_successor_build_support.py \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" \
	  --output "$(PATH_STAT_ROOT_SUCCESSOR_OUTPUT)"

verify-native-path-stat-root-successor:
	$(if $(strip $(PATH_STAT_ROOT_SUCCESSOR_REPORT)),,$(error Set PATH_STAT_ROOT_SUCCESSOR_REPORT to the completed two-object native build report))
	$(PYTHON) -I -S -B tests/disk_init_path_stat_root_successor_build_support.py \
	  --verify-only "$(PATH_STAT_ROOT_SUCCESSOR_REPORT)"
