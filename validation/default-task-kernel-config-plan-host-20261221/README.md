# Shared configuration planner: ordinary host qualification

This increment delivers the ordinary HIA table planner, its author and ABI, its native admission builder, and an independent Python oracle and host test. The host qualification exercises the exact admitted R2 object through its two borrowed-buffer exports. It does not install a page table or grant a physical page to an owner.

## Observed result

The actual host job completed 7,749 native calls in 5,783 groups: 1,448 accepted and 6,301 refused. There were 5,707 prepare calls and 2,042 read-only check calls. All calls used the same three live, mutually disjoint root allocations, with 1,966 uninterrupted follow-up calls within groups.

The tests covered all 478 admissible configuration-page positions, four resident-end boundary examples, twelve invalid borrowed-view shapes, 500 invalid request-bit cases and eight additional range/equality cases. Every one of the 4,224 table/receipt bytes was separately nonzero on preparation. The checker refused modifications at each of the 512 table leaves and each of the 16 receipt words; extra controls changed present, writable, user, accessed, dirty, page-size, physical-address and NX bits.

All three complete backing buffers, including extra capacity and both 64-byte guards per buffer, were compared before and after each call: 72,453,150 bytes, of which 5,951,232 were guards. The stored gzip expands to 147,009,131 bytes containing all 7,749 original JSON records. A separate saved replay rechecked every record without new subject calls, compilation or guest execution. Thirty-six negative controls reject malformed records, including booleans/floats used as integers, changed data/guards, displaced pointers, duplicate JSON keys and nonfinite numbers.

The complete 17,617-byte loaded native text was identical before and after the calls. The loaded shared object was sealed with all four memfd seals; its full text and metadata equal the admitted object and linked native R2 image. Native admission remains one object and two ABI records, with zero external calls; gate capacities remain separately 24 objects and 1,024 ABI records. The original stack policy remains 3x plus 4,096 bytes: the component requires 24,112 bytes of the fixed 65,536-byte envelope.

## Reproduction

From the matching frozen source root, with the original native R2 report and pinned qualification dependencies available:

~~~sh
python3 -I -S -B tests/test_default_task_kernel_config_plan_host.py \
  --native-report ../native-r2/report.json --output ../host-new
python3 -I -S -B tests/test_default_task_kernel_config_plan_host.py \
  --verify ../host-r1/report.json
~~~

The first command performs new ordinary native calls. The second command rereads complete saved bytes and the native qualification without executing the subject, compiler or QEMU. Reports retain their original absolute path bindings. The archive includes all native R2 output files, all host output files, the full 185-file frozen source set, and the independent saved review. The original compiler/tool identities and their qualification artifacts remain explicit external prerequisites; this archive does not claim a portable replacement for those frozen toolchain releases.

## Integration boundary

The request's configuration/table physical numbers are ordinary input data in this host test. No CR3 switch, TLB refresh, CR0.WP or EFER.NXE observation, physical ownership, live alias walk, concurrent publication, or real paging transition was performed. Final-state checks do not establish the temporal order of receipt stores. The original source keeps publication of its magic after the other writes; concurrent atomic publication is unqualified. The default runtime remains unchanged, and whole Linux acceptance stays **HOLD**.

## Native compiler input and integration

The retained first compile attempt was rejected before the native object was produced. Six diagnostic stages isolated empty lines between function definitions as the incompatible input. The author now omits those empty lines; the logic, opcode set, pinned compiler, original admission and stack policies are unchanged. R2 then compiled the entire object twice under an empty PATH with byte-identical results. All 449 original failure, diagnostic and repair files (3,689,887 bytes) are retained in `native-compiler-input-repair-history.tar.xz`, with their complete member manifest.

The independent root review checked all 580 qualification-capsule members against their original bytes and file modes, and reread the complete 147,009,131-byte host trace. The original frozen documentation is retained inside that capsule. The published documentation corrects a location description to directory entry 2 (the 4–6 MiB interval); no frozen qualification input was edited.

The existing TLS workflow now rebuilds this planner with its released core and disjoint producers, performs the ordinary host campaign, and verifies the saved result again during the final whole-campaign reread. This adds a CI gate; the local R2 and host results above keep their original execution identities. Hardware integration proceeds in a separately versioned two-root workspace candidate.
