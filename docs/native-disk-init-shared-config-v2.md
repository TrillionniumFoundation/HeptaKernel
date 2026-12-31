# Shared VM v2 configuration producer

This separately versioned **source-only** adapter produces the configuration consumed by the shared VM and prepared brk coordinators. It has not been installed in a kernel image, compiled as a native graph, or executed in a guest.

~~~text
native_disk_init_shared_config_v2(
    state:mutbuf65600, phase:readbuf8, request:readbuf32
) -> u64
~~~

Its three roots occupy six machine argument words. The profile is Disjoint; effects are read, write and trap.

## Preserve the existing admission path

The first operation calls the existing native_disk_init_anon_config export from src/disk_init_anon_config_v1.hepta. That provider remains byte-for-byte unchanged. The adapter propagates every nonzero full-width result immediately and stores v2 fields only after the provider returns zero.

The original provider continues to enforce:

- Exact root lengths 65600, 8 and 32 before payload access.
- Boot phase 8 and request version 1.
- Aligned system-context, page-table and image-end addresses in the original bounded geometry.
- The complete 65600-byte context envelope and 24576-byte table envelope below the image end, with their original disjointness requirements.
- Every byte initially zero in [0,4096) and [8192,40960) before the first publication store.

The original request stays at version 1. The resulting header has version 2.

As the original ABI states, numeric geometry does not inspect or authenticate the native addresses of the supplied buffers. A production caller must bind the actual system address, original table address, accepted image end and phase storage. This adapter preserves that obligation.

## Exact header changes

The unchanged provider produces all 32 original header words. The adapter replaces these words, writing the v2 magic last:

| Byte offset | Value | Purpose |
| --- | ---: | --- |
| 184 | 752 | Canonical brk state |
| 192 | 8736 | Live shared brk book |
| 200 | 16928 | Staged shared brk book |
| 208 | 2048 | Shared receipt workspace |
| 216 | 24576 | Shared shadow workspace |
| 224 | 0x40008000 | Brk arena start |
| 232 | 0x40048000 | Brk arena end |
| 240 | 5184 | Shared metadata and books extent |
| 248 | 0 | Required reserved word |
| 8 | 2 | Shared configuration version |
| 0 | HKVMC002 | Shared configuration magic |

Other original header words remain unchanged. Pool and claim pointers still derive from the system address at offsets 40960 and 53312. The full envelope remains 65600 bytes. These retained fields satisfy unchanged sc_config_extra checks when the original numeric geometry succeeds.

On success, the combined provider and adapter write only [0,256). Phase, request, metadata, pool, paging header, claim and the rest of the supplied context retain their original bytes. On original refusal, every byte of every root is preserved.

Publication uses byte stores under exclusive caller custody. There is no atomic publication or concurrent-reader claim; no observer may see the intermediate v1 header.

## Required boot order

Configuration must precede the protected policy bootstrap. Policy occupies [1280,1408), inside the original configuration owner's required-zero head. Initializing it first causes the unchanged admission to refuse.

The planned coupling is:

1. Retain the accepted image and reach phase 8 through the existing boot chain.
2. Invoke this adapter while both original required-zero intervals remain empty.
3. Publish singleton policy from the same accepted immutable image.
4. Supply accepted load ranges at1168/32 and the independent initial byte ceiling at1200, then perform existing shared ownership initialization.
5. Admit a live prepared brk route only after these owners and boot bindings exist.

The adapter does not perform steps 1, 3, 4 or 5. Actual cold caller, original return edge, linked image and runtime order remain pending.

## Executed source model

validation/source-shared-config-v2-20261231/model-v8.json records an actual bounded source-model run:

- 80 scenarios: 13 successful configurations, 37 shape or geometry refusals, and 30 phase or freshness refusals.
- All 13 valid configurations accepted by the original ac_config and sc_config_extra bodies interpreted from the pinned coordinator source.
- Independent numeric geometry compared with the original config_geometry body.
- All 32 single-word header corruption controls rejected by original consumer checks.
- Four incorrect-source controls detected: omitted provider, ignored original refusal, wrong shared-book offset, and truncated private status.
- Repeated initialization refusals and the configuration-before-policy ordering check.

The evaluator models the unchanged v1 provider using an independent byte-level contract oracle. It interprets the new adapter and original consumer/numeric/read helper bodies. It does not load any native provider.

The portable evaluator is tests/disk_init_shared_config_v2_model.mjs. The corresponding Python harness is tests/test_disk_init_shared_config_v2.py. That Python file had not been executed when this V8 report was retained because the executor was unavailable.

No native compilation, native target call, guest execution or physical brk campaign is reported. ABI metadata remains SOURCE_ONLY; boot coupling and full Linux acceptance remain pending.

## Reproduce source checks after executor recovery

~~~sh
python3 -I -S -B tools/author_disk_init_shared_config_v2.py --check
python3 -I -S -B tests/test_disk_init_shared_config_v2.py --output build/shared-config-v2-source-model/report.json
~~~

Use a fresh report path. The Python harness refuses to overwrite an existing report.

The portable JavaScript module exports a default runModel(files) function. Its input map contains exact source texts for src/disk_init_shared_config_v2.hepta, src/disk_init_anon_config_v1.hepta and src/disk_init_shared_vm_coordinator.hepta. It returns a JSON-safe source-model report. Verify author/source bindings before using a checkout.

## Remaining native and runtime work

Native qualification must compile the unchanged v1 provider and adapter with the locked compiler, admit the two-object graph, bind all object text and its one external call relocation, and prove both export stack bounds. The expected graph has three ABI records: two exports and one import.

Adoption also needs an explicit cold-call/return binding, actual pointer custody, accepted-image-derived policy initialization, the load-range/ceiling producer, and retained connected observations of the prepared coordinator. No assembly identity rewrite or replacement provider is supplied here.
