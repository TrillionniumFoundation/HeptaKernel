# Separate 327-page retirement derivation; no default adoption.
.PHONY: check-directory-workspace327-retirement test-directory-workspace327-retirement-source
check-directory-workspace327-retirement:
	python3 -I -S -B tools/author_directory_workspace327_retirement.py --check

test-directory-workspace327-retirement-source: check-directory-workspace327-retirement
	python3 -I -S -B tests/test_author_directory_workspace327_retirement.py -v
