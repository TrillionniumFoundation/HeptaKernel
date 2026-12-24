# Native Linux PCP order and freelist-index primitives v1

The original pinned Linux 7.3.4 mm/page_alloc.c helpers
pcp_allowed_order, order_to_pindex and pindex_to_order are used by
rmqueue_pcplist, the PCP-free drain/index selection and related allocation
paths. The [source lock](../compatibility/native-linux-pcp-index-v1-source-lock.json)
binds five complete original Git blobs and exact relevant function/constant
excerpts. The configured scope is x86-64 4KiB pages, PMD_SHIFT=21,
HPAGE_PMD_ORDER=9, PAGE_ALLOC_COSTLY_ORDER=3, three PCP migratetypes, and
CONFIG_TRANSPARENT_HUGEPAGE off/on. The original C is compiled in both
configurations. No live PCP list or physical frame is constructed.

The five HIA scalar exports in the [ABI](../compatibility/native-linux-pcp-index-v1-abi.json)
separate raw original mapping from admission. The original order-to-index
mapping can produce an index for unsupported PCP orders; a separate
checked route applies pcp_allowed_order before mapping. A valid but
not-admitted order returns UINT64_MAX-1, distinct from invalid adapter
domain UINT64_MAX. The raw inverse mapping accepts all u32 indices
(original arithmetic), while the explicitly checked inverse only accepts
the original configured 12/14 list roster. Migration types outside 0..2,
orders outside the documented 0..10 mapping domain and out-of-u32 raw
values are refused, not presented as original C results.

The exact u32 divide-by-three uses multiply by 2,863,311,531 followed by
shift 33: the product fits u64 and the reciprocal is
(2^33+1)/3. The added fractional error is <1/6 for all u32 inputs;
the greatest remainder fraction of division by three is 2/3, so it
cannot change the floor. The proof covers the complete u32 range;
actual native tests sample extensive boundaries and random values rather
than claiming exhaustive 2^32 machine calls.

Run tests/linux_pcp_index_v1_run.py with the original qualified disjoint
compiler directory, directory containing the five full pinned upstream
files, and a fresh external output directory. The [actual receipt](evidence/linux-pcp-index-v1-actual.json)
records 37,376 actual native cases, 29,274 valid cases compared with
exact original C (14,636 non-THP, 14,638 THP), 8,102 invalid-domain
adapter refusals, and 39 valid but not-admitted PCP selections.
Eight actual compiled native mutants are detected. The original binary
without required checked-shift trap effects was refused at compile time;
qualified disjoint compilation with truthful effects succeeds.

All five exact native machine stack bounds from the strict analyzer are
1,032/1,176/1,048/1,320/1,064 bytes, conservative largest
3*(1,320+8)+4,096=8,080 ≤16,384. A real separately protected 16KiB host
pthread independently executes every 37,376 scalar input with complete
4KiB caller reserve unchanged, read-only corpus and two actual guard
faults. These are host and native scalar proofs; real kernel callchain,
live list ownership, refilling/draining/freeing, IRQ, physical frames,
TLB, default and production integration remain HOLD. No full buddy/PCP
allocator or full Linux acceptance is claimed.
