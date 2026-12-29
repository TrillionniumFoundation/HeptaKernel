# Copied request bit-mask and priority observations

Standalone ordinary LP64 HIA candidate for pinned Linux
`req_phys_gap_mask` and `req_get_ioprio` on copied scalar fields.
No actual request or BIO, physical address, DMA, driver access, priority
change, or scheduling operation is performed.

ABI: 24-byte little-endian snapshot (bit index, Boolean associated-BIO
observation, zero-extended u16 copied priority), then a 16-byte result
(mask u64 and zero-extended observed priority). The original signed
32-bit expression 1<<bit is defined here for bit 0..30 only. Larger
copied unsigned-char bit indices are refused before any original or
native shift, not normalized. Wrong shape/width/profile also yields a
separate adapter -22 return with no write.

Original mask at bit0 is zero; at bits1..30, the signed complement
converts to unsigned long with high bits set. The observed priority is
zero when no associated BIO is present, not an actual scheduling
priority decision. The original C fixture uses local copied fields
only, exact source expressions, LP64 width assertions and O0/O2/UBSan.
Independent scalar model and two real cold native objects agree,
including all 65,536 copied priority values with/without presence.
Five compiled semantic mutations and complete 31..255 undefined-domain
refusals are retained.

    python tests/test_linux_blk_request_mask_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

No real request, DMA mapping, or production kernel acceptance.
