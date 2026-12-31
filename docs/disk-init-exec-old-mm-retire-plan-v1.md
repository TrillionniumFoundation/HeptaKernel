# Old address-space retirement plan v1

The candidate builds an authenticated inventory for the first exec transition from the original six-frame image to the private eight-frame image. It identifies the old six image frames and every nonzero anonymous-book entry, while preserving all eight prospective frames.

The entry `native_disk_init_exec_old_mm_retire_plan_v1` takes a 65,600-byte read-only ownership context and a disjoint 36,864-byte output. Exact-size checks precede payload access. Once both extents are valid, the complete output is cleared and the existing current-MM owner runs once over three read loans from the same context. Its complete nonzero return value is forwarded; every loan ends before the candidate emits a plan.

## Ownership and inventory

The candidate depends on the final current-MM owner published in commit `657b7511cf2bf00218c793f95948c8743df89e21`, source SHA-256 `04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb`. Only pending-bootstrap phase 1 is admitted. The provider establishes the exact PMM allocation set, arena membership, generation binding, and disjointness of the old six, anonymous entries, and prospective eight.

Records appear in deterministic order: the six original claim slots, followed by nonzero anonymous slots in their original order. Each record contains kind, original slot, physical address, and independently resolved arena index. Capacity is 70 records. Fixed boot paging pages are outside the PMM-owned inventory and do not enter this list.

The output copies all 12,288 pool bytes, all 12,288 original claim bytes, and all 8,192 current-state bytes used by the provider. These complete snapshots let a later consumer bind the exact checked state. The `HKXRT001` magic is written last. Unused record slots, reserved header bytes, and padding remain zero.

| Output range | Content |
| --- | --- |
| 0–255 | Version, sizes, counts, generations, phase, paging roots and snapshot offsets |
| 256–2495 | Up to 70 records, 32 bytes each |
| 2496–4095 | Zero padding |
| 4096–16383 | Complete PMM pool snapshot |
| 16384–28671 | Complete original six-frame claim snapshot |
| 28672–36863 | Complete current-state snapshot |

A plan records what could be retired after the transition. It grants no allocation lease or permission to free. The terminal still has to retain exclusive authority, bind the snapshots, publish the new page tables, and retire every old translation before releasing a listed frame. The candidate does not perform those operations.

## Completed checks

The final HIA source is 17,230 bytes with SHA-256 `5bbed635c8393b307b17c8386e942f4f2b610cd57b82b575fa7a85cfbaa2b7d9`. Authoring preserves complete inverse comparisons for the retained read, write, and arena helpers. Four new functions also have an exact inverse check for their block-parameter SSA renaming.

Two actual invocations of the original qualified disjoint compiler, with an empty PATH, exited zero. Their complete outputs are identical: 16,952 bytes, SHA-256 `b73b62ef680e58fd5a879a98a75c04702f326ee77cd1f03a4df67bdf30de6a91`. The original static ABI reader observes the four-word exported interface and one six-word read-only provider import. This is an object and ABI result; it does not establish a complete linked runtime or a new stack bound.

The owned-byte HIA interpreter completed 24 cases: 21 fixed-source cases and three deliberate source-weakening controls. There were 19 actual current-MM owner calls. The largest case used 1,818,236 instructions within the unchanged shared 20,000,000-instruction limit, with no resets.

Positive cases cover the six-frame minimum, sparse anonymous entries, all 70 records, three arenas, and a clearly identified pending-state derivation from the saved original runtime105 context. Refusals cover extent errors, committed or unknown phase, prospective overlap, extra or missing allocation, duplicate anonymous entries, schema and generation changes, and complete 64-bit provider returns. The controls detect skipping the owner, accepting committed phase, and retiring prospective frames. Complete before/after buffers, ordered writes, loan events and input sources are retained.

## Evidence and remaining integration

The capsule in `validation/exec-old-mm-retire-plan-v1-20261231/` contains all source inputs, both compiler commands and streams, the used original compiler and qualification receipt, 431 original static-reader project inputs, six source-authoring commands, and every data case. Its archive and published parts have complete byte and mode readback.

The first parts-restoration attempt refused a restorer that had acquired one extra trailing LF during file transport. That failure, its exact prior archive and script, and the correction record are retained. The fixed restorer matches the original 5,325-byte SHA-256 exactly; the expected hash was not changed. No source, compiler or data case was repeated for this transport correction.

Pending integration includes an actual current-MM publisher, privileged page-table installation, old translation retirement across relevant aliases and CPUs, complete free sequencing, and repeated-exec pending-eight ownership. The candidate makes zero PMM operations and zero physical frees. It has no native-subject or guest execution qualification and is not adopted by the runtime defaults.
