# PMM bitmap-weight offline link inputs

The complete saved input bytes are available for all five opt-in PMM targets at checkpoint `64d839bd18ce59a0a8d5e8e70ad21b60c6b4f3d3`. No support compilation or boot assembly is needed to reuse this exact input set. No new linker, native, Analyzer or guest execution occurred in this preparation.

## What was checked

The original `foundation-regression-20261210` two-part XZ was read as data. All 4,266 original members, representing 299,913,918 payload bytes, passed full size, POSIX mode and SHA checks. Only 64 selected originals (2,442,283 bytes) were materialized; the complete expanded tree was never written.

All fifteen historical support objects and five boot variants are present. Each historical support has its one expected global export, no undefined symbols, no external relocations and no HIA metadata. All fourteen renamed support objects preserve their parent's complete text; the preserved dishonest control has the same property. The five boot objects have only `_start` as a global definition. Their nineteen undefined names resolve to fourteen of the support exports, the PMM entry, and four linker-script symbols. The retained `pf_gate_f0` support is not referenced by these boot variants.

The fifteen corresponding HIA sources, the dishonest source, boot.S, linker.ld, boot fixture, fixture packer and ordinary compiler lock are byte-identical to the original archive. All 38 selected historical Make rules also match the current Makefile. The whole Makefile has additional integration hooks and is explicitly not claimed identical.

The five measured replacement-chain objects are reused unchanged: named consumer `68150ce1`, find-bit packed `444ce06b`, find-bit provider `ff34ebe1`, packed weight `dfce8348`, and weight provider `0b55d698`. Their complete objects/text, ELF exports, six imports and seven CALL relocations match the original named-consumer report. They contain 11 typed exports and 5,600 metadata bytes.

## The five target inputs

The hw, free-stale, reserved-missing and tail-dirty targets each use one fixed boot object, the 15 ordered support objects, and the five-object weight chain: 21 input objects. Their complete input relocation counts are 499, 500, 500 and 500 respectively.

The no-op observation control uses its fixed boot object, the same 15 supports, and the original dishonest PMM object: 17 input objects and 493 input relocations. It contains no new typed chain.

`input-catalog.json` gives full path, byte count, SHA-256 and Git identity for all 26 unique objects. `offline-link-plan.json` contains the five exact ld argv arrays derived from the current Make include. Those command arrays are a preparation artifact; operational paths, supervision and execution authorization remain unbound. The plan includes no ELF32 conversion or guest command.

## Metadata and caller boundary

The fifteen old supports and dishonest control are fixed historical artifacts without `.hia.abi`; their exact identities form an explicit legacy boundary. They are not admitted through a generic untyped-object exception. The five new objects retain their exact original typed metadata and call graph. Their whole 5,600-byte metadata concatenation and all seven rel32 patches must be checked after a future link.

The fixed assembly passes six machine words to `pmm_bitmap_integrity_f0`: request pointer/24, state pointer/8192, unused pointer/8. The named typed entry has parameters [readbuf, mutbuf, mutbuf], u32 result and read+trap effects. The source requests base 0x600000, count 17 and reserved prefix 1, and snapshots the full state and PTE around the call. This source and byte compatibility does not establish a new linked-image stack, interrupt, SMP or runtime result.

## Saved evidence and budget

`selected-inputs.tar.gz` is a new lossless data-only transport: 75 members, 3,355,909 payload bytes, 3,420,160 TAR bytes and 374,793 gzip bytes. Its 499,725-byte canonical base64 is fully reversible. It retains the selected original objects, parent objects, original reports/streams/source evidence, the five measured typed objects, and the exact data inspection method/plan/result/streams.

The one data inspection exited 0 after 3.996 seconds. The original ELF helper contributed only its pure `elf` function; no candidate process or proof function was invoked. The data-checker exit inventory contained 106 files and 9,574,556 bytes. After the selected transport was written, the root plus the actual Python binary occupied 17,283,499 bytes before the custody JSON. These are named observation phases, not projected future link totals.

The 26 unique link objects total 554,160 bytes. With the original linker script and the previously qualified ld plus nine saved libraries, the known minimal link inputs total 8,331,467 bytes. The latter tool/library transport is identified from original actual plan `314221db`; it was not recovered or executed by this task. Future whole-task accounting must include every physical input, output, source, tool, library, receipt and transport copy under 128 MiB, with the original 64 MiB per-file cap. The 299 MB original archive was streamed and is not a retained expanded directory.

The original foundation receipt preserves its own source-scope caveat: default make-test evidence was not a clean frozen whole-tree qualification. No Linux-wide or new guest acceptance claim is added here.

## Current status

Saved input bytes and symbol closure: PASS. New HIA compilation, assembly, linking, objcopy, Analyzer, native and guest calls: zero. New linked image, whole kernel stack and runtime results: pending.
