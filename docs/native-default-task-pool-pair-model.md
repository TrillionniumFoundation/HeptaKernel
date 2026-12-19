# Independent ordinary model for the default task pool pair

**Status: source authored and statically reviewed; Python, compiler, component and guest execution are pending.** The numbers below are a designed inventory derived from the source loops. They are not a passed campaign.

This package contains `tests/default_task_pool_pair_oracle.py` and `tests/default_task_pool_pair_cases.py`. It targets the exact public contract at source checkpoint `8b26a1bb3bf991bc01b1c59457ca02dc83860b3d`:

- Production source: `src/default_task_pool_pair.hepta`, 92,026 bytes, SHA256 `b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2`.
- ABI: `compatibility/default-task-pool-pair-abi.json`, Git blob `b7a69a313d223546408bd5837605c186b6c2a205`.
- Current boot predicate: the complete original `pmm_boot_valid` from `src/disk_init_arena_pmm.hepta`, Git blob `43202fe9928d10abcbd9c48c928a46a98d335dc2`. The model uses the current image-end ceiling 0x5df000.
- Discovery: original `src/pmm_multi_init.hepta`, SHA256 `9fc9c1271b68aa35f2a634dd7cfc366e22475cb78b4cbede5b85ae71b2538a8d`.
- Allocation: original `src/pmm_multi_arena.hepta`, SHA256 `d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c`.

The earlier partial model checkpoint `148f0f159f287415e04b805b169dcf185b34a54d` contained only provider and boot-record arithmetic. This package adds the complete two public operations and the normal allocation case inventory. It does not change any production HIA, ABI, compiler, lock, builder, workflow, or native gate.

## Independent expected bytes

The oracle does not parse, interpret, import or execute HIA. It does not load a native library or dereference an address stored in a record. Its only library dependencies are Python `hashlib` and `struct`.

Discovery is modeled using unions of usable byte intervals, sets of eligible page numbers, and subtraction of every page touched by an enabled nonusable record or reservation. Disabled map records still undergo original u64 geometry validation. Usable adjacent fragments are joined before rounding to whole pages. The model retains each enabled/nonvolatile bit's original meaning, including full-u32 kind and attributes data. It groups the resulting pages into the original bounded arenas and encodes their table and bitmap bytes independently.

The page allocator model decodes the complete original metadata format into arena intervals and occupied-page sets. Allocation selects the first available physical page in original table order that satisfies the page-unit alignment. It changes the selected bit and that arena's full-u64 free count, preserving every other byte. The public caller model additionally compares complete 4,096-byte before/after metadata, including capacity tails.

These arithmetic models are for the two fixed domains: [0xc01000,0x2000000) and [0x2000000,0x4000000). They do not grant physical ownership. Their public callers supply only these bounded windows. Generic model helpers are not a service for accepting arbitrary untrusted host-sized page ranges.

## Public roots, failure order and retained bytes

| Entry | Root order and exact view sizes |
| --- | --- |
| init | boot read 16,384; work mutable 53,504; pair mutable 49,408 |
| validate | boot read 16,384; pair read 49,408; work mutable 53,504 |

The pair holds header 256, complete boot 16,384, and two domain 16,384 records. Work adds one 4,096-byte snapshot at 49,408. Every expected result includes the entire supplied root, including its separately allocated tail beyond the nominal view.

The model checks lengths before reading payload fields. It then applies the original current boot predicate. Init tests the entire public pair for zero after boot admission and before touching private work. Validate checks its four initial header words and complete stored boot copy before recomputation.

Once recomputation starts, all 53,504 private work bytes are cleared, both domains' complete requests and initial headers are prepared, and then the left domain runs before the right. A failure in the left domain therefore leaves the right request prepared but its stage still zero. A failure in the right domain retains the complete left domain and the actual latest private snapshot.

Each domain follows sizing, exact-size initialization, initial count, six allocations, and final count. The initialization reply is first seeded from the complete sizing reply. Every original u32 result is retained in its separate eight-byte field before translation. The domain stage-result word retains the raw result for sizing/initialization/count, and the translated semantic result for the allocation phase. Insufficient measured free pages leaves a successful sizing reply and raw zero while the public operation returns -ENOMEM.

The full 4,096-byte snapshot is replaced before every allocation. After both domains succeed, it therefore describes the right domain immediately before its sixth allocation. It is not a copy of the final claimed state.

Only successful init copies the complete pair body and then the magic. Every refusal leaves the entire public pair unchanged. Validate never writes the pair. A complete-pair mismatch may occur after private work already contains a complete READY candidate; that nonzero result does not authorize using it. The oracle models final bytes. Neither the oracle nor a post-return root comparison independently observes the processor's individual store order or grants concurrent publication safety.

## Stable interfaces for the normal host harness

`oracle.MASK` is the full 64-bit mask. `oracle.SIZES` is:

```python
{
    "init": (16384, 53504, 49408),
    "validate": (16384, 49408, 53504),
}
```

`oracle.predict(entry, bodies, lengths=None)` returns:

1. The complete u64 result, including two's-complement refusals.
2. A tuple of all complete after-root bytes in the same argument order.
3. Model-only attribution.

The attribution always contains `model_import_path` (a list of `provider:domain:operation` strings), `public_pair_published` and `private_work_recomputed` booleans. It also retains independent modeled provider requests, replies, returns, state sizes and before/after state hashes. These fields describe the expected call path. They are **not independently measured native provider entry counts**. A successful public operation has 20 modeled original-provider calls; a future host must report actual subject entries separately.

`cases.campaign(seed)` returns `(rows, design)`. Each row uses the existing normal default-authority interface:

```python
dict(name=str, entry="init" or "validate",
     before=(boot_bytes, work_or_pair_bytes, pair_or_work_bytes),
     lengths=(length0, length1, length2),
     root_ids=(id0, id1, id2), reused=(previous_root_ids,), category=str)
```

The same root IDs move with their allocations when init's work/pair argument order is reversed for validate. The host must keep those exact native allocations alive, compare their complete actual contents with the planned before bytes, and pass the actual retained roots. It must not replace an actual output with a modeled intermediate.

The case generator's pure setup calls create fixture data only. They are excluded from subject counts. All 38 malformed-shape rows use fully allocated legal memory: every declared length fits its real allocation, including the N+1 and N+8 cases. This source contains no inaccessible-pointer call, protected-page probe, huge fictitious view, modified machine code, or fault experiment.


## Designed inventory

The authored inventory is **1,636 public entries: 754 init and 882 validate**, with **420 retained-root argument reuses**. There are 4,488 distinct root allocations in the designed inventory (3×1,636 minus 420 reuses). These are planned source counts until the case generator and native host have actually run.

Thirty-two successful histories each perform init, validate twice, repeat-init refusal, and validate again. Six private-failure histories each perform a late-failing init twice on the same allocations and then validate the still-unpublished pair. Together they require the 420 actual allocation reuses.

The 713 selected pair-byte mutations comprise 8 early four-word header mismatches, 69 stored-boot freshness mismatches, and 636 late full-pair mismatches. Every case still requires full-root comparison, not a comparison limited to its changed byte. The 85 dirty-output positions are tested with two different nonzero bytes plus one all-0xff output.

| Category | Planned entries |
| --- | ---: |
| retained-root-history | 160 |
| zero-through-seven-pages | 16 |
| independent-arena-capacity | 18 |
| exact-window-six-pages | 4 |
| full-u32-map-kind-and-attributes | 98 |
| enabled-overlap-exclusion | 98 |
| byte-union-and-reservation-rounding | 22 |
| window-half-open-clipping | 9 |
| all-map-record-geometry | 36 |
| all-module-record-geometry | 9 |
| valid-full 64-far-record | 8 |
| current-boot-fixed-full 64 | 30 |
| current-boot-duplicate-full 64 | 32 |
| current-kernel-end-boundary | 9 |
| boot-info-boundary | 8 |
| boot-map-storage-boundary | 12 |
| boot-full 64-flags | 9 |
| canonical-count-boundary | 8 |
| module-count-boundary | 7 |
| boot-derived-count-full 64 | 4 |
| whole-public-empty-admission | 171 |
| complete-pair-recompute-and-freshness | 713 |
| fully-allocated-shape | 38 |
| refusal-precedence | 14 |
| late-private-failure-before-publication | 12 |
| full-current-boot-freshness | 6 |
| complete-private-work-replacement | 8 |
| full 64-public-record-is-data | 24 |
| retained-private-failure-history | 18 |
| seeded-complete-ordinary-records | 32 |
| many-arenas-large-metadata | 3 |

The independent 32-arena limits include a successful 32+32 case; the union is not incorrectly capped at 32. Three additional cases combine 32 arenas with nearly full windows and up to 62 real module records. Other cases cover 0..7 available pages, exact six-page endpoint layouts, short and overlapping usable fragments, disabled and nonvolatile records, module reservations at byte boundaries, geometry errors even in disabled or out-of-window records, u64 endpoint overflow, current boot duplicates and bounds, late right-domain refusal, stale boot precedence, all metadata/reply/request regions, full-u64 public numeric values, and seeded complete boot payloads.

The host must journal all actual before/after roots and guards before asserting equality, then replay them. It must bind the original three objects, complete loaded text and every source/tool identity. This model/case package does not implement or waive those custody requirements.

## Qualification boundaries

No Python model run, source compilation, native entry, provider call, physical allocation, hardware instruction, guest boot, scheduler switch, page-table change, default exit/wait operation or runtime adoption is claimed by this checkpoint. Parser execution and the complete native matrix remain pending.

All numeric physical addresses are ordinary data. A successful standalone initializer over fresh buffers cannot grant a second live owner of the same physical pool. The real initializer still needs authenticated boot provenance, exclusive one-time ownership and versioned VM/usercopy consumers. The old consumers' single-pool contract is unchanged.

The original provider objects return their own bounded status set in this campaign. Full-byte comparison checks storage width for those actual results; it does not claim arbitrary injected high-u32 provider-status coverage. There is no provider substitution or machine-code mutation here.

The unchanged intended gate remains 3 objects / 6 ABI records / 2 external calls under capacity 24. Both public exports still need a fresh standalone proof of 3×(8+C)+4,096≤65,536 before any subject execution. Full image boot/fault/syscall/IRQ proofs and physical backing remain separate obligations.
