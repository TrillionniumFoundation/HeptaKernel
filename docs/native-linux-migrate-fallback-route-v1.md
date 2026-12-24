# Native Linux original fallback first-candidate metadata route

The pinned original Linux allocation fallback loops __rmqueue_claim and
__rmqueue_steal use the existing fallback policy in descending and ascending
order respectively. The [exact source excerpts](../compatibility/native-linux-migrate-fallback-route-v1-source-lock.json)
include the original NOFRAGMENT conditional and claimable NOCLAIM break.
They stop immediately before the original get_page_from_free_area,
so this is only the first metadata candidate or early stop. A found
candidate does not imply a successful block claim; original allocation
may reject it and continue after an effect. No such effect is executed.

The [ABI](../compatibility/native-linux-migrate-fallback-route-v1-abi.json)
accepts a stable read-only 240-byte snapshot: configured mode/order,
pageblock/start-migratetype/mobility, exact u32 flags, explicit
CONFIG_ZONE_DMA32, and eleven free-area count/list-mask records. Before
any decision the whole snapshot is validated. A claim scan starts at
MAX_PAGE_ORDER, raises its minimum to pageblock_order only when the
original NOFRAGMENT/configuration conditions apply, skips EMPTY,
and stops on NOCLAIM. The steal scan ascends from the requested order.
The returned first candidate, order, migration type or distinct stop
reason and visited-area count are metadata only.

The reproducible tests/linux_migrate_fallback_route_v1_run.py uses
original qualified Core/disjoint compilers, full pinned upstream sources
and new external output directory. It reruns the exact native fallback
provider and original dual-CMA tests before building the native typed route.
The existing unchanged gate24 actually admits two objects, four ABI
records and one relocation, legal six-scalar original provider import.
No unregistered provider/effect profile is admitted. The
[actual receipt](evidence/linux-migrate-fallback-route-v1-actual.json)
records 34,254 native route observations, 34,240 original C consumer
observations, 34,240 original C consumer observations with actual HIA
provider, 14 separate adapter refusals, 23,145 found, 10,576 empty/no
candidate and 519 NOCLAIM early stop, plus 12 real read-only guard cases.
The original C fixture is compiled for both CONFIG_ZONE_DMA32 choices.

Missing/duplicate/wrong-result typed providers are refused by native
gate24 (codes 10/9/8, full output canary unchanged). Five actual route
mutants and an actually typed but semantically wrong provider are
detected after type admission by independent behavior checks.
The combined strict linked machine-code stack is 5,544 raw bytes;
unchanged conservative three-context+4KiB =20,752 >16KiB, hence HOLD
for kernel deployment and real IRQ/caller qualification.
No actual claiming, page movement, free-list mutation, reclaim, frame
publication, TLB, production/default switch or full Linux acceptance.
