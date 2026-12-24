# Linux original fallback policy oracle excerpts

Exact selected Linux 7.3.4 source declarations and functions are extracted
from mm/page_alloc.c, mm/page_alloc.h and include/linux/mmzone.h.
The compatibility source lock records complete original Git blob and SHA-256
identities, original SPDX headers, and exact excerpt hashes; the runner
verifies all original files and reconstructs each excerpt. The original
copyright and license apply; see the original Linux COPYING material.

The independent host C adapter supplies only a local stable list-emptiness
snapshot, nr_free and configuration/policy values. It calls the original
functions and observes the original output-argument contract, not actual
free lists, pageblock claiming or migration.
