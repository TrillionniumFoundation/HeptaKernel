# Independent review of the eight-object 327-page retirement graph

## Conclusion and scope

The original R1 linked ordinary graph is internally consistent: all eight complete object texts, 22 ordinary ABI records, eight actual rel32 call edges, and all 15 exported entry graphs were re-read and checked. A fresh read-only decoder stream covered all 220,163 linked text bytes and 34,429 instructions. The unchanged stack analyzer reproduced every reported export bound. The maximum is 19,896 bytes of transitive export debt; including one external CALL return gives 19,904, and the existing policy requires 3 × 19,904 + 4,096 = 63,808 bytes within 65,536.

This review ran zero HIA compilers, zero native gates, zero subject entries, and zero guests. It does not prove actual table installation, physical ownership, exclusive lease adoption, or a whole-image stack. It does not reuse the older 65,200-byte result.

The reviewed report is:
`/home/qq/.heptakernel-active-6caa/directory-workspace327-retirement-native-r1/closed-graph-r1/report.json`
(1,080,729 bytes, SHA256 `64d43465e0b8ee837124eb7a2446a4060015b3203430738a9c6678a63fa2cc04`).

The original builder omitted three author inputs from its recorded source inventory: `src/disk_init_workspace_claim.hepta`, `src/default_task_workspace_activation.hepta`, and `compatibility/disk-init-workspace-claim-abi.json`. The original author pins them and boot's new R2 fixes the inventory with a fresh graph. This review checked all 239 recorded source files against their frozen copies and separately re-read the three exact pinned originals. That later read does not repair or relabel R1. R2 must carry its own report and evidence.

## Actual provider graph

All target addresses below were independently decoded from the final signed rel32 displacement, with original call opcode, relocation type/addend, target symbol, complete patched object text, and provider metadata checked.

| Caller role | Provider/export | Actual call sites | Signature |
|---|---|---:|---|
| claim | memory / native_directory_workspace327_admit | 1 | (readbuf, mutbuf) → u64; effects 14 |
| retirement | mapping / native_directory_workspace327_mapping_check | 1 | (readbuf, readbuf, mutbuf) → u64; effects 14 |
| mapping | initial_paging / native_default_task_domain_paging_check | 2 | (readbuf, readbuf, readbuf) → u64; effects 10 |
| mapping | memory / native_directory_workspace327_check | 1 | (readbuf, readbuf, mutbuf) → u64; effects 14 |
| initial_paging | explicit owner_v2 / native_default_task_domain_owner_check | 1 | (readbuf, readbuf) → u64; effects 10 |
| memory | e820 / boot_native_e820 | 1 | (readbuf, mutbuf, mutbuf) → u32; effects 14 |
| memory | reservation / boot_native_reservation | 1 | (readbuf, mutbuf, mutbuf) → u32; effects 14 |

The eight object spans do not overlap. There are 15 unique ordinary global providers and no undefined final symbols. The final 7,296-byte metadata section equals all eight complete original metadata sections in the explicit link order, with no invented provider signatures. The owner object is the separately selected owner_v2; it is not silently substituted into an old v1 report.

The complete 13 generic admission, full-text, stack, and verification functions are byte-identical AST source segments of the original pinned workspace builder.

## Complete export stack composition

All rows below were reproduced from the new R1 linked machine code, including internal calls and exported wrappers. The policy is the existing standalone policy, not a generic guarantee for a new caller.

| Export (common prefixes abbreviated only in this table) | Transitive export bytes | With CALL return | Policy required bytes |
|---|---:|---:|---:|
| native_disk_init_directory_workspace327_claim | 11,800 | 11,808 | 39,520 |
| native_directory_workspace327_retirement_check | 19,816 | 19,824 | 63,568 |
| native_directory_workspace327_retirement_prepare | 19,896 | 19,904 | 63,808 |
| native_directory_workspace327_retirement_validate | 19,896 | 19,904 | 63,808 |
| native_directory_workspace327_mapping_prepare | 18,104 | 18,112 | 58,432 |
| native_directory_workspace327_mapping_check | 18,104 | 18,112 | 58,432 |
| native_directory_workspace327_admit | 9,992 | 10,000 | 34,096 |
| native_directory_workspace327_check | 10,344 | 10,352 | 35,152 |
| native_default_task_domain_paging_init | 16,296 | 16,304 | 53,008 |
| native_default_task_domain_paging_check | 16,312 | 16,320 | 53,056 |
| native_default_task_domain_owner_init | 13,544 | 13,552 | 44,752 |
| native_default_task_domain_owner_check | 13,480 | 13,488 | 44,560 |
| native_default_task_pair_owner_check | 14,664 | 14,672 | 48,112 |
| boot_native_e820 | 6,456 | 6,464 | 23,488 |
| boot_native_reservation | 4,776 | 4,784 | 18,448 |

There are 172 distinct analyzed native functions across the exports. The maximum chain traverses retirement → mapping → initial paging → owner_v2. Its complete addresses and each function's direct calls are saved in `linked-static-r4/function-graphs.json`.

The policy headroom is only 1,728 bytes. Under the same multiplication policy, an otherwise unchanged nested caller would consume that headroom with 576 additional synchronous bytes. This arithmetic is a planning limit, not a qualification: the actual new caller, stack-entry alignment, callback/capture debt, all branches, and privileged phases still need their own complete final-image analysis. No interrupt/NMI nesting, bootstrap prefix, or other stack receives credit from this ordinary .so.

## Caller extents and alias requirements

The actual exported wrappers marshal register pairs into internal argument records and call the HIA body. They do not validate physical pointer ownership or root overlap. Source shape checks validate lengths. The caller must provide readable/writable, stable, valid backing for the declared extents and the required exclusive lifetime.

| Entry | Exact roots in bytes |
|---|---|
| retirement_check | input 320,320; writable RAM work 24,576 |
| retirement_prepare | input 320,320; writable record 369,728; writable RAM work 24,576 |
| retirement_validate | input 320,320; readonly record 369,728; writable RAM work 24,576 |
| mapping_prepare/check | input 221,696; record 271,104 (mutable only for prepare); writable RAM work 24,576 |
| claim | boot 16,384; writable control 24,640; writable payload 1,339,392 |

Mutable roots must be disjoint from every simultaneously active other root. In particular, the retirement record and RAM work cannot overlap the original input or one another, and the claim payload cannot overlap boot/control. Otherwise successful preparation can clear a live input, or a provider refusal can mutate bytes still being treated as readonly. These are caller obligations, not a new demonstrated rejection path.

There is one intentional readonly overlap in the actual retirement → mapping call:
- mapping record is retirement input [64, 271168);
- original mapping input is retirement input [320, 222016), exactly the saved input nested at mapping-record offset 256.

Both views are readonly. The separate 24,576-byte RAM work root is passed unchanged and must not alias either. A caller must not impose an all-pairs prohibition that incorrectly rejects this valid readonly overlap.

The current0/current1 snapshots are input [271168, 295744) and [295744, 320320). The output record contains a full input snapshot [256, 320576), candidate0 [320576, 345152), and candidate1 [345152, 369728). These intervals are exact; they are not views of the 327-page payload.

## Publication and phase constraints

Shape/header refusal happens before the imported mapping checker. Once that checker is called, RAM work retains its real writes even if a later table/phase check refuses. A refused retirement prepare preserves the complete output record. Success clears/builds its record, copies the complete input, fills both 3,072-word candidates, writes the header body, and publishes the record magic last. Validate rechecks the full snapshot and both candidates; changed input is stale (-11), malformed table/record is -5, and a valid but unsupported phase pair is -95.

Only phase pair [1,1] (both retired and unmapped) admits preparation/validation. The readonly checker can inspect phases 0..2. These phase integers do not authenticate actual CR3 history. The ordinary graph neither executes the privileged alias retirement nor installs candidate pages, and it does not bind the two actual hardware roots.

Claim zeros exactly 1,339,392 bytes only after valid shape, a completely zero 64-byte control header, and successful RAM admission. It publishes the rounded extent and retained marker. It has no reset/reclaim entry; repeat claim is refused before payload writes. The directory owner must still receive the logical 1,336,192-byte subview, leaving 3,200 rounded tail bytes outside that owner's ABI.

## Evidence and review process

All new review files are under the independent sibling:
`/home/qq/.heptakernel-active-6caa/directory-workspace327-retirement-abi-review-r1`.

The successful read-only analysis job is `1a29eb0cd59-d253-bac6`. Its report is `linked-static-r4/report.json`, 158,820 bytes, SHA256 `bd76e9a66decb6e86fb71015b0b383c76c5a4b9605933586ed85bc21e91bc5cc`. The fresh full decoder stdout is 2,987,815 bytes, SHA256 `63de9b7dca29cd6c142af6376fbd4212102be6aeb7c906e1edac3a6e0da7687f`; its exact command/status/stderr are saved beside it. The 3 extra source-pin reads are in `extra-author-inputs-readonly-r1.json` (764 bytes, SHA256 `a9c7146d3e8de9d393c4ecab6a151be62b60d86f1d02b66b3b6786f5895ad3d0`).

Three earlier audit-driver failures are retained: two missing-u32 parser errors and one script SyntaxError. All occurred before decoder or subject execution. They are not subject failures or successful controls.

The first overview was inadvertently created inside the original build output, then immediately moved to this sibling. The original report bytes stayed unchanged, and after the move the complete original output path inventory had no extra/missing files. The successful audit performed an end-of-call complete reread of all its original source/object/tool inputs and rechecked that original output inventory. No original report, source, object, or gate was edited.
