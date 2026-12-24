# Pinned original PCP scalar oracle

The .inc files contain exact selected original Linux 7.3.4 declarations and
function bodies from the five upstream Git blobs listed in the compatibility
source lock. Their respective original SPDX headers and full source digests
are preserved there. The runner reconstructs every excerpt after verifying
the complete files. The original copyright and licenses apply. See the
original Linux COPYING material retained in this repository.

The independent host adapter supplies CONFIG_PAGE_SHIFT=12 and x86 PMD_SHIFT
from the pinned header, with CONFIG_PGTABLE_HAS_HUGE_LEAVES and original
CONFIG_TRANSPARENT_HUGEPAGE on/off. It calls the original scalar functions,
or the explicit checked adapter routes. It never constructs or modifies a
live PCP list, page, or allocation context.
