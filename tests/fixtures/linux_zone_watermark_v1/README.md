# Original Linux watermark oracle excerpts

The .inc files are verbatim selected functions/constant declarations from
Linux 7.3.4 commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, retaining the
original upstream copyright and license of each source file:
mm/page_alloc.c (GPL-2.0-only), mm/page_alloc.h (GPL-2.0-or-later),
include/linux/mmzone.h (GPL-2.0). See the original Linux COPYING material
in this repository. Complete upstream Git blob and SHA-256 identities and
the excerpt hashes are in the adjacent compatibility source lock. The
qualification runner requires the full original files and reconstructs
these exact excerpts before using them.

oracle.c is a separately authored host snapshot adapter, not a Linux
kernel build or a live page allocator. Its list emptiness and counters
represent a supplied stable metadata snapshot; the three original
functions, flags and migratetype declarations are not rewritten.
