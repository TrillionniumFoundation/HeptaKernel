# Separate source and independent model controls; no default adoption.
.PHONY: check-directory-workspace327-lease test-directory-workspace327-lease-source
check-directory-workspace327-lease:
	python3 -I -S -B tools/author_directory_workspace327_lease.py --check

test-directory-workspace327-lease-source: check-directory-workspace327-lease
	python3 -I -S -B tests/test_author_directory_workspace327_lease.py -v
