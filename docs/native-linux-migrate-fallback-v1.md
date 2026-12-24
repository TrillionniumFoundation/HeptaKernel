# Native Linux fallback migratetype metadata policy

Pinned Linux 7.3.4 mm/page_alloc.c should_try_claim_block and
find_suitable_fallback determine the original first eligible ordinary
fallback migratetype and whether whole-block claiming is worth trying.
The [source lock](../compatibility/native-linux-migrate-fallback-v1-source-lock.json)
binds three complete original Git blobs and exact original function,
fallback table, FALLBACK enum, list-empty and migratetype declarations.
The original C adapter runs those unchanged bodies under both CONFIG_CMA
choices and CONFIG_MEMORY_ISOLATION, with ordinary local list snapshots.

The [ABI](../compatibility/native-linux-migrate-fallback-v1-abi.json)
provides two pure native HIA scalar exports. The original should-claim
heuristic includes whole-pageblock and half-pageblock threshold, original
unmovable/reclaimable condition and mobility-disabled policy. The original
fallback order is reclaimable then movable for unmovable requests;
reclaimable then unmovable for movable; unmovable then movable for
reclaimable. When claimable is requested and the heuristic denies,
NOCLAIM precedes even nr_free==0. Otherwise nr_free==0 or absent fallback
lists returns EMPTY. Only FOUND with a non-null output pointer writes a
migratetype in the original C. The HIA result encodes the result and
observed mt output, using 255 for no output. Invalid adapter domains
return UINT64_MAX, separately from original enum values.

Run tests/linux_migrate_fallback_v1_run.py using the qualified disjoint
compiler directory, full pinned upstream files and a fresh external output
directory. The [actual receipt](evidence/linux-migrate-fallback-v1-actual.json)
records 558,312 native cases and 558,294 exact original C observations
in each CMA configuration, with identical independent model digest.
Tests exhaust all 11×11 valid order/pageblock combinations, three start
migratetypes, eight control combinations, all 64 logical list masks, and
nr_free zero/one/u64-max representatives; original nr_free only tests zero.
Both original result priority and output/null/unchanged behavior are
checked, plus 18 explicit invalid adapter vectors. Eight actual compiled
HIA mutants are detected by original C and independent model.

Actual strict raw synchronous stacks are 1,224 and 2,040 bytes;
unchanged conservative bounds 7,792 and 10,240 ≤16,384.
A real protected 16KiB host pthread executes all 558,312 scalar calls
with complete 4KiB volatile caller reserve, read-only corpus and two
actual guard faults. This is not actual kernel/IRQ stack deployment.
No page allocation, actual pageblock claim, page movement, reclaim, live
free list, physical publication, flags or TLB operation is executed.
No production or default switch, or full Linux acceptance, is claimed.
