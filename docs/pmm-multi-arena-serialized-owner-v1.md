# Actual default multi-arena provider: opt-in serialized owner

The existing disk-init allocator's link-views provider is a distinct ABI
from the legacy single-arena allocator: 32-byte request, 24-byte reply,
packed 1–32 arenas, each with up to 65,536 pages, up to 264,480 bytes total.
The candidate uses the existing native HIA 24-byte serialized metadata owner
and the exact former six-word transport assembly via a separate include.
Its public opt-in name is `candidate_native_disk_init_pmm_pages`.
The original `native_disk_init_pmm_pages` provider is linked as the actual
unchanged original adapted object, under its original symbol. The independent
host test exposes an alias `f0` for the existing original model/guard harness.
The three direct wrapper calls, native machine text, typed original provider
ABI, all objects and compiler qualifications are checked. No default caller,
original provider source, existing gate24 graph, or production selection is
changed. The alternative bridge is not asserted to be an admitted gate24
provider itself.

The lock wraps the entire original admission/validation, mutation and reply.
When acquired, the original allocator determines every result, including
error precedence and table-order selection; contention returns independent
transport BUSY before original reply or state bytes change. A released lease
does not grant a separate per-page lifetime credential. Addresses are
metadata only, never physically published in this qualification.

```sh
python3 -I -S -B tests/pmm_multi_arena_serialized_v1_run.py \
  --core-compiler /path/to/qualified/core \
  --views-compiler-dir /path/to/qualified/views \
  --kernel-compiler-dir /path/to/qualified/kernel \
  --output /path/to/new-output
```

The [actual receipt](evidence/pmm-multi-arena-serialized-actual.json)
records independent Core, actual default link-views and serialized
link-views arms: 7,753 actual native calls per arm with full status, reply,
guards and 9,568,604 state bytes per arm equal, all eight original statuses,
32 seeds/5,120 trace steps and exact maximum packed layout. The candidate
also passed all 314 real guard-page observations, including 288 read-only
state cases. The separately retained baseline includes the four original
native mutation refusals.

Three eight-thread tests on three arenas in non-address table order and
one real two-thread test on the **full 32×65,536-page, 264,480-byte packed
metadata** passed. Actual 134,559 wrapper attempts included 3,611 accepted
original calls and 130,948 BUSY responses, with 1,154 claims/releases and
original double-free refusals each, 865 claims outside the first arena,
588 full state/owner checks, four late-arena corruption refusals with every
state byte unchanged, and zero duplicate live claims. The independent
atomic live set and whole packed oracle are checked at barriers. A direct
unguarded original provider actually returned a query reply under a held
candidate owner, distinguishing this invalid substitute; the true candidate
returned BUSY without writes and subsequently accepted retry after release.
An actual native false acquisition (no-store CAS) was also refused.

These are host ABI/metadata observations, not physical memory mapping
or TLB coherence, and not throughput measurements. Physical frame lifecycle,
real default graph integration and kernel SMP/IRQ qualification for this
larger provider remain HOLD. No dynamic physical publication, production
adoption or whole-Linux acceptance is inferred.
