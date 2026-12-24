# Original pinned Linux allocator watermark caller slice

get_page_from_freelist_slice.inc is the exact original portion of
mm/page_alloc.c at Linux 7.3.4 commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, from the initial
ZONE_BELOW_HIGH test through the opening of the failed selected-watermark
branch. The following actual original effect is cond_accept_memory;
this is deliberately not included. zone_wmark_helpers.inc contains the
exact original zone flags and watermark accessors from
include/linux/mmzone.h. The original respective files are GPL-2.0-only
and GPL-2.0 and retain original copyright. The complete source lock and
exact excerpt hashes are versioned in compatibility. The local C fixture
uses only an ordinary owned stack snapshot and local flag word; returns
at original branch boundaries, never performs actual allocation or effects.
