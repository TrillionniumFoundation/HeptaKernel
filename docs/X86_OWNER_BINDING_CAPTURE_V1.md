# Owner binding capture v1

Status: static source and finite reference data only. HIA, VM, Python, compiler, native, guest and default-runtime execution remain unperformed. No existing source or runtime callsite changes.

## Concrete producer and canonical scope

New source: src/x86_owner_binding_capture_v1.hepta.
New ABI: compatibility/x86-owner-binding-capture-v1-abi.json.

The source preserves all five functions of src/x86_native_owner_dispatch.hepta byte-for-byte and appends a new producer. Its export list keeps f0–f4 and adds only f17; f5–f16 are internal helpers. The complete two-span inverse restores the parent file. No park/take, rollback, owner CAS, default callback, frozen plan, constructor, gate, IRQ-data component, VM or harness is modified.

The proposed link name for f17 is hia_capture_owner_selected_binding_v1. Its six u64 arguments are registration address, expected OLD generation, expected epoch, actual current IRQ-frame address, logical Q304 address, and private624-byte output address. Zero refuses; nonzero is the selected physical-frame numeric address. This is not IRET authorization.

## Registration from owned resources

The owner registration is80 bytes, ten full little-endian u64 words: HOSREG01 magic, version1, epoch-cell address, owner-generation-cell address, two slot-cell addresses, explicit logical slot0/slot1 mapping, and the two actual per-task physical stack tops.

An authentic owner must populate these from its owned task/stack/slot allocation, not from ordinary receipts or the old syscall/IRQ tops. Under real exclusion, it establishes an independent nonrecycled epoch covering the retained complete task/context association. When the association changes, its actual epoch must invalidate old tickets. This source samples the epoch but does not initialize or advance that namespace. No existing main243 callback produces this registration automatically.

The logical request is produced from the same stable A1960. The current frame address comes from the authentic IRQ-entry owner. These origins and stable allocation lifetimes remain caller obligations.

## Implemented binding and raw capture

The actual old-generation selector f4 performs the unchanged live hardware and owner CAS checks and returns a slot-cell address. The producer reads that cell, verifies the active cell is zero, derives the two frame addresses using the actual selected cell and current IRQ frame, and samples the epoch.

Both frames must be16-aligned complete160-byte images in distinct registered windows [top-16376,top). R80, Q304, output624 and all epoch/owner/slot cells are complete valid ranges, pairwise disjoint, outside both windows. All u64 identity words remain full-width. The selector uses OLD generation; prior must not exceed U64_MAX-2.

The output contains B464 at offset0 and raw160 at offset464. B embeds Q304 at offset160. The Q logical-frame-address word is preserved; it is never replaced by a physical frame or cell address.

After confirming every output word is initially zero, the producer writes19 B payload words,38 request words, then20 raw words. Each physical raw word is compared against the already-copied Q frame at output+304. It repeats the actual owner/slot/epoch check, fences, and publishes B.magic last by CAS. Success uses78 value-setting CAS attempts. It does not perform a park/take or increment owner generation.

The read primitive CAS(address,0,0) is an RMW with write effect. All addressed source words must be genuinely mapped, owned RW memory. Logically unchanged source contents do not mean hardware write-free access.

## Failure and output lifetime

Late frame disagreement, stale state, failed output CAS or a fault may leave partial private bytes. On a fresh, exclusively-owned zero output, no new valid marker is published until the final step. The caller discards all624 bytes on zero return or exception.

An already-nonzero output is refused without clearing it. An outside actor can also change its marker. Failure therefore does not promise to erase all preexisting or externally-written markers. The object is admitted only by the actual successful call plus exclusive ownership; a standalone magic value is not provenance.

The successful B/raw object is bound to one old-generation handoff under the same exclusion interval. Keep it immutable through validation and the physical handoff; do not reuse it after generation or association changes. Reuse requires a genuinely private fresh zero object and a new authenticated transaction, not resetting a shared marker.

## Actual callsite and remaining integration

Pinned assembly e0186c31 contains the successful sequence:
old f4 selector → load returned cell into cached frame → f2 park/take with rollback → f3 owner publication → terminal return checks.
The relevant successful select/load is near lines1205–1213, switch near1259–1265 and owner publication near1394–1399. Other adjacent calls are observer negative controls. The aliases are fixed by601f81cc; another literal f4 in the fixture is a timer operation.

This is a bounded kernel-task fixture, not an already-connected CPL3 default path. No patch or executable wrapper for that fixture is supplied. The current callback ABI explicitly says default_runtime_connected=false.

The proposed production hook is the capture point before park/take. Under actual owner exclusion, build stable A/Q, call f17 independently, then make separate frozen plan(A,B,Qverified), gate(A,Qverified), and IRQ-data eligibility(B,Qverified,raw) calls. The plan/gate already use four frames and cannot be nested beneath another HIA wrapper. Revalidate the actual selected cell against the cached physical frame before the original f2/f3 sequence. Preserve rollback/poison behavior and the real terminal's live IF/CS/SS and saved-frame checks.

Still missing are production registration initialization, authenticated epoch issuance, genuine1960-byte aggregate/accounting-history production, serialization spanning the entire transaction, CR3/TLS/TSS ownership and resource lifetime, and a deliberate default callsite. Existing1408-byte TLS data cannot reconstruct missing accounting history.

Two finite event counterexamples deliberately change owner or frame after the final check and can still publish. Thus repeated samples and B.magic do not prove multiword atomicity or stability. Real caller exclusion remains essential.

## Static bounds and data

New blocks have at most50 instructions; block arguments use at most9 words below the existing16-word ceiling. The new closure has3 frames and conservative5528 IR /1457 blocks, below65536/8192. Original f2:start has66 unchanged instructions and is not reached by f17. The whole kernel-tlb file is not claimed compatible with the ordinary64-line VM; no parser or budget is changed.

The161 finite cases include71 frozen logical-plan successes:68 satisfy new physical capture geometry and3 preserve8-versus16 alignment refusals.154 stable inputs produce76 mathematical publications and78 refusals;5 late/output races refuse and2 external-assumption counterexamples remain explicit. The reference coalesces immutable registration reads and is not a HIA trace or a hardware run.
