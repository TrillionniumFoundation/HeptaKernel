# Native Linux page allocator watermark predicate v1

The [Linux 7.3.4 pinned source](../compatibility/native-linux-zone-watermark-v1-linux-source-lock.json)
binds the real mm/page_alloc.c functions
__zone_watermark_unusable_free, __zone_watermark_ok and
zone_watermark_fast (the fast predicate used by the original
get_page_from_freelist). Their exact original function bodies, original
allocation flags, migratetype and order constants are selected from three
full verified upstream Git blobs. The original C fixture is compiled
before each comparison under both CONFIG_CMA choices, CONFIG_MMU,
CONFIG_MEMORY_ISOLATION and default MAX_PAGE_ORDER=10, on x86-64.

The HIA export native_linux_zone_watermark_v1 accepts a stable read-only
272-byte snapshot described by the [ABI](../compatibility/native-linux-zone-watermark-v1-abi.json).
It implements the unusable-page reservation, signed available pages,
MIN_RESERVE/NON_BLOCK/OOM reductions and strict comparison against the
selected lowmem reserve. Higher order admission requires at least one
nonempty eligible list in a nonzero free-area count at or above the
requested order. CMA and highatomic permissions are distinguished;
isolation lists do not satisfy admission. Mode 2 also implements the
original order-zero fast check with unsigned threshold and actual
minimum-watermark retry when boost and allocation flags permit it.

This is a snapshot ABI, not a live struct zone, lockless counter acquisition,
or buddy allocation. Fields contain exact u32 allocation flags, signed
two's-complement free pages and nonnegative representable counters.
Invalid shape/mask/domain or signed-overflow-producing required arithmetic
returns UINT64_MAX. These adapter refusals are deliberately distinct from
original kernel bool results; no claim is made for overflowing, incoherent
or out-of-profile Linux calls. Real physical counts and any selected
reserve are supplied by the caller. The original C mixed signed/unsigned
comparison is retained unchanged; only its GCC sign-compare warning is
suppressed in the host oracle.

Run tests/linux_zone_watermark_v1_run.py with the qualified disjoint compiler
directory, the directory containing three full pinned files page_alloc.c,
page_alloc.h and mmzone.h, and a new external output directory.

The [actual receipt](evidence/linux-zone-watermark-v1-actual.json) records
24,072 native cases, 23,950 valid cases also checked against the exact
original C (11,988 non-CMA and 11,962 CMA), 122 independent adapter refusals,
and 12 real read-only guard-page observations. Tests cover all 11 orders,
all six logical migratetype mask bits, count-zero cases, preceding vs
suitable order, strict equality, signed negative pages, overflow,
MIN_RESERVE/NON_BLOCK/OOM combinations, CMA and highatomic access, and
fast/boost fallback. Eight actual compiled HIA mutants are detected by
the independent mathematical model and exact original C. Duplicate
empty-PATH native compilations, no relocation/undefined symbols, exact
loaded machine text, and original excerpt/full source hashes are verified.

The existing strict stack analyzer measured 8,216 raw synchronous bytes.
A conservative three-context plus 4KiB estimate is 28,768 bytes, exceeding
16KiB: kernel deployment is HOLD, not a certified stack qualification.
The initial incompatible Core v8 compile refusals are retained; the actual
qualified disjoint profile succeeds. No full buddy allocator, Linux live
zone integration, physical allocation, mapping, publication, or production
switch is inferred. Full Linux acceptance remains HOLD.
