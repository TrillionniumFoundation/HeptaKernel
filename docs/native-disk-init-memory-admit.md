# Native disk-init memory admission

The standalone HIA coordinator `native_disk_init_memory_admit` owns phase 1 publication, the admission counter increment, the 32-byte request copy, the call to the original memory provider, and complete u64 status publication. The four provider objects remain byte-identical.

The component has fresh native and host qualification. Runtime integration is pending; this result does not claim an 81-object boot, guest execution, or full Linux acceptance.

## ABI and existing storage

The disjoint export uses three roots and six SysV register words:

`(low: readbuf, extra: readbuf, startup: mutbuf) -> u64`

| Root | Size | Storage |
| --- | ---: | --- |
| low | 1,048,576 bytes | [0, 0x100000) |
| extra | Original provider validates dynamic length | [__kernel_end, 0x5df000) |
| startup | 184,240 bytes | [boot_request, boot_stack), observed as [0x400050, 0x42d000) |

The startup aggregate ends before the active boot stack. No storage relocation is required.

| Field | Offset | Bytes | Behavior |
| --- | ---: | ---: | --- |
| Request | 0 | 32 | Read and preserve |
| Phase | 48 | 8 | Publish 1 |
| Count | 160 | 8 | Increment with u64 wrap |
| Status | 168 | 8 | Save complete provider u64 |
| Captured RSP | 264 | 8 | Preserve |
| Work view | 167,856 | 16,384 | Copy request, then lend exact view |

Every aggregate byte in [0,48), [56,160), and [176,167856) stays unchanged, including existing runtime context, page tables, descriptor tables and user storage. There is no aggregate clearing.

Invalid outer low/startup shape returns full-width -22 before writes. Otherwise phase and count publication precede the request copy. The copy occurs before the provider, including EBUSY. The original provider checks work[32:160) for -16 before request and extra-length validation. The coordinator does not move extra validation ahead of that check.

The previous status remains intact until the provider returns. The work loan ends before the status field is written. Provider returns are saved and returned as their original u64 without remapping or truncation.

Assembly will keep the RSP machine observation immediately before the HIA call. HIA phase publication follows that observation. Under the retained one-BSP, IF-clear startup, provider-visible order and final records are preserved; identical intermediate instruction timing is not claimed. Privileged transitions and traps are outside this component.

## Native and host evidence

The caller contributes 3,650 text bytes. The admitted graph contains 5 objects, 9 ABI records and 4 cross-object relocations within the existing capacity24. It imports only native_disk_boot_memory. That owner and boot_native_mmap, boot_native_e820 and boot_native_reservation are compiled twice and checked against the retained original objects.

The builder freezes its source inputs and compiler identities, checks actual ABI records, prelink input/output/workspace hashes, linked library bytes and identical compile outputs. It reads the compact original provider report without loading the full runtime report.

| Fresh calls | Count | Coverage |
| --- | ---: | --- |
| Real coordinator | 61 | 12 successes, 39 provider refusals, 10 shape refusals |
| Controlled coordinator | 130 | 120 instrumented import entries and 10 shape refusals |
| Direct original provider, separate | 51 | Complete work comparison for each admitted real call |

Real cases cover low/high metadata, dynamic/empty extra windows, maximum map/module/string fixtures, invalid requests, busy receipts, combined busy/invalid inputs, full-width lengths and two replay refusals. The independent interval oracle checks status, receipt and canonical rows. A separate unchanged provider call supplies complete work bytes for differential comparison; this is not described as an independent full-work model.

Controlled imports check exact pointers/lengths, the completed request copy, phase/count publication, previous status until return and preserved RSP. Ten complete u64 statuses, three counters including UINT64_MAX and four extra lengths including UINT64_MAX are covered. Controlled calls receive no real-provider credit.

The run compared 803,546,192 coordinator-root bytes, 835,584 provider-work bytes and 46,464 retained guard bytes. Complete guarded allocations are 187 content-addressed gzip blobs: 56,482,352 unique raw bytes compressed to 230,014 bytes. Every blob hash and all191 observations were read back. Explicit external HIA entry invocations total242; internal function calls are not included.

Measured elapsed time was about10.14 seconds and peak RSS87,532KiB. Earlier host work interrupted by executor reset remains UNKNOWN with no pass credit. The accepted native/host runs were fresh after reconstruction.

## Reproduction

Build:

    python tests/disk_init_memory_admit_build_support.py --provider-report <original-provider-report> --core-compiler <core> --views-compiler-dir <views-dir> --disjoint-compiler-dir <disjoint-dir> --output <new-native-output>

Run:

    python tests/test_disk_init_memory_admit.py --native-report <new-native-output>/report.json --output <new-host-output>

Read back saved complete observations without new native execution:

    python tests/test_disk_init_memory_admit.py --verify-report <new-host-output>/report.json

Reports bind original dependency paths. Restore those paths before replay. The containing private evidence checkpoint records exact original paths and member hashes. Public metadata contains bounded counts and hashes; raw observations remain separate.

See compatibility/disk-init-memory-admit-abi.json and validation/memory-admit-component/result-summary.json. Full Linux acceptance remains HOLD.
