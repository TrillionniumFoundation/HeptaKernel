# Actual retained-image snapshot boot, 112 objects

This additive experiment connects the qualified ordinary snapshot to a real boot prefix. Four actual guest executions read the retained V1 code and four data pages through their established user virtual mappings and save them in the first 24 KiB of an ACTIVE 1 MiB bootstrap workspace. The original six-page HKUSR001 claim remains owned until boot halt. No page is transferred to the paired candidate metadata.

The predecessor is the frozen 111-object report with SHA-256 `b667647f9d8accc8fed994c3e77f5cb3c006d64cefd235936639571620777212`. Its historical 110-object source identities remain explicit; the experiment does not qualify the repository's current default source as if those historical dependencies were interchangeable.

## What executes

The genuine prefix performs original memory admission, original PMM claim issuance, user-page publication and CR3 activation, image loading, temporary loader-alias retirement, and the existing privileged workspace lease. The later pair and domain components produce candidate metadata. The image planner produces its checked schedule. The new call follows only a complete zero planner return.

| Call view | Virtual address | Bytes | Actual authority |
| --- | --- | --- | --- |
| Code, read | 0x40000000 | 4,096 | Genuine retained V1 user code mapping |
| Data, read | 0x40004000 | 16,384 | Four genuine retained V1 data mappings |
| Snapshot work, mutable | 0x620000 | 24,576 | First six pages of the already ACTIVE bootstrap workspace |
| New call observations | 0x562000 | 24 | New resident BSS record |

The new resident end is 0x563000, below the unchanged 0x5de000 ceiling. The six-word transport sets only arguments, invocation/result/completion observations and a full-width success guard, then halts. It adds no RSP manipulation and performs no mapping or owner-state transition.

The graph contains 112 complete native objects. All 111 predecessor objects are preserved byte-for-byte, and all 147 native external rel32 call sites are rebound in both final images. The added ordinary object has no external calls. The original whole-boot analyzer follows the new actual call site and still requires 65,056 / 65,536 bytes; no stack capacity or policy was changed.

## Actual guest observations

The qualified QEMU wrapper and binary ran the following matrix:

| Board | RAM | Result |
| --- | --- | --- |
| PC | 64 MiB | One actual snapshot call, complete five-page payload copied |
| PC | 128 MiB | One actual snapshot call, complete five-page payload copied |
| PC | 32 MiB | Original missing-right-domain refusal, snapshot uncalled |
| Q35 | 64 MiB | One actual snapshot call, complete five-page payload copied |
| Q35 | 128 MiB | One actual snapshot call, complete five-page payload copied |
| Q35 | 32 MiB | Original missing-right-domain refusal, snapshot uncalled |

The four calls copied 81,920 payload bytes. The native implementation writes 20,480 source bytes and a 128-byte header in each successful work allocation, touching six workspace pages. Verification compares the entire 24,576-byte output, including its reserved zero area, and the complete 1,056,768-byte workspace reservation including both 4 KiB guards. Every other workspace byte remains equal to the actual pre-call snapshot.

Hardware execution breakpoints capture exact call boundaries without software text patches, register injection or observer data writes. Successful cases use five sequential hardware breakpoint sites; the missing-right-domain cases use two. QMP memory reads, saved full roots and debugger transcripts are retained.

Immediately before and after the new call, the observer verifies CPL0, IF clear, the same actual CR3, unchanged CR4 with SMAP and PCID clear, and immutable executable text. It validates the exact six ABI words from actual registers. All 3,072 live page-table words are compared, allowing only the original monotone hardware A/D changes. Actual code/data leaf PFNs are bound to the complete original claim and to independently dumped physical page bytes. All 256 workspace PTEs are checked against the established supervisor-writable NX mapping.

The observer also compares all six original physical pages, complete claim and PMM roots, pair/domain roots, planner output, original retirement records, lease roots, boot information, runtime state and system context. The work starts wholly zero in the actual ACTIVE lease. The final snapshot is checked against the independent byte model using actual pre-call code/data bytes. Zero call markers in the two refusal cases are explicitly treated as uncalled, not successful.

## Keeping the earlier evidence honest

Five complete runtime binding functions are derived from frozen 111-source functions with declared, reversible substitutions for the object count, resident end and added branch. Their complete byte coverage and native relocations remain checked.

Four older observer functions retain their full claim, page, table and root predicates. Their workspace endpoint alone moves to the new pre-snapshot checkpoint, because this is the first legitimate consumer that changes the workspace. The new observer then compares the complete final reservation and guards. Exact function-source derivations bind every declared substitution in both directions; no broad predicate omission is used to accommodate the new writes.

The guest driver performs a complete saved-data verification after all six boots. A separate saved-only replay reruns the observers and all runtime identity checks with zero new native subjects or guest boots. Raw full snapshots, fixture disks, code images, call transcripts and reports remain the evidence; expected model bytes do not replace actual outputs.

## Scope and next boundary

The call consumes the existing exclusive bootstrap workspace borrow while the original physical claim remains live until halt. This is real physical copying into already authorized workspace memory. It is not old-page revocation, paired-root activation, allocator-authority transfer, scheduler integration or full Linux acceptance. The paired left metadata still names pages retained by V1, so it has no physical grant.

A separate ownership V2 branch is required to avoid creating the legacy global issuer in the first place, or otherwise provide a real revocation and borrower protocol. That branch must establish the unique allocator, exclude retained kernel/device/module/workspace reservations, account for all active borrows, validate actual CPU and mapping stability, and use explicitly V2 consumers. A changed header or phase number cannot supply those permissions.

## Commands

```sh
python3 -I -S -B tools/build_disk_init_task_pair_image_snapshot_v1_runtime.py --prior-report FROZEN_111_REPORT --native-report SNAPSHOT_NATIVE_REPORT --strict-report SNAPSHOT_SAVED_REPORT --output NEW_RUNTIME
python3 -I -S -B tests/test_guest_disk_init_task_pair_image_snapshot_v1.py --runtime-report NEW_RUNTIME/report.json --qemu QUALIFIED_WRAPPER --qemu-binary QUALIFIED_BINARY --output NEW_GUESTS
python3 -I -S -B tests/replay_disk_init_task_pair_image_snapshot_v1.py --report NEW_GUESTS/report.json
```

## Frozen receipts

- native: `/home/qq/heptakernel-cc6-image-snapshot-v1/native-r2/report.json`; 163958 bytes; SHA-256 `4df637a9ff4e6129649d9602af80f7da8a1bbab8fc3e7551316f39dc2e809f7d`.
- native_saved: `/home/qq/heptakernel-cc6-image-snapshot-v1/strict-saved-r2.json`; 2079 bytes; SHA-256 `d586a52010e9ce7a730cc5bd7a3cb80f63b48ec575205bd4664bf5fb90e56c03`.
- runtime: `/home/qq/heptakernel-cc6-image-snapshot-v1/runtime-r1/report.json`; 1746987 bytes; SHA-256 `63cb1a2307169a05293703683c0c65cf948c7bd201b133d3156f3323ec518ec5`.
- guests: `/home/qq/heptakernel-cc6-image-snapshot-v1/guests-r1/report.json`; 4849172 bytes; SHA-256 `8dba515280575d936bfd60b1d6c85db76837505cffcaf35145c26f771da1573e`.
- guest_saved: `/home/qq/heptakernel-cc6-image-snapshot-v1/saved-r1/report.json`; 1714 bytes; SHA-256 `59b4a6609f6f15e9f24bc0ff3b3b70ce98673164f13564f59f41e014243246f0`.
