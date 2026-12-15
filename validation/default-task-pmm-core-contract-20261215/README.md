# Original PMM cores for a dual-domain initial admission

## Status

This is a read-only source contract review. It supplements the default callback wiring review at `d94a18b97d0ef689b780418f0d4682d7652b1882`. It does not implement or qualify a dual-domain owner.

The review reads thirteen complete files at `4ae54efdf34ccb95401f1f1810d31331fe3efb00` (569,349 UTF-8 bytes) and records twenty-one complete function bodies in [report.json](report.json). No repository program, compiler, native subject, guest, or altered machine code ran. No raw object was newly loaded. Object SHA values below are read from retained qualification evidence, not a new execution result.

The component under design belongs to the kernel agent. Its exact new public extents, offsets, implementation, native binding, source controls, and normal-buffer qualification remain pending.

## Which implementation is actually selected

The original builder `tests/disk_init_pmm_build_support.py` selects `src/disk_init_arena_pmm.hepta`. The similarly sized historical `src/disk_init_pmm.hepta` is not its selected source. Five boot-limit lines differ. The active source and both unchanged reusable provider cores are separately identified in the JSON.

Both reusable cores use **(request: readbuf, reply: mutbuf, state: mutbuf) -> u32**, with read, write, and trap effects and no imports. The ordering of the two mutable roots matters.

| Role | Original source and export | Linked export | Original source SHA-256 |
| --- | --- | --- | --- |
| Discovery | `src/pmm_multi_init.hepta`, `pmm_multi_init` | `native_disk_init_pmm_discover` | `9fc9c1271b68aa35f2a634dd7cfc366e22475cb78b4cbede5b85ae71b2538a8d` |
| Page allocation | `src/pmm_multi_arena.hepta`, `pmm_multi_arena` | `native_disk_init_pmm_pages` | `d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c` |

The original builder changes the profile header, export declaration, and public function name. Its adapted complete source hashes were independently reconstructed from these fixed source bytes: discovery `a95eeddae7e56be0eb8cd693ed02d694ca07d83ab78aa9f1d2a47a6033ec1789`, pages `92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c`.

The retained evidence at [standalone.json](https://github.com/TrillionniumFoundation/HeptaKernel/blob/10c363047c13fc5bdb9960de4d361cd9133ea8d2/validation/native-disk-init-memory-start-20261213/standalone.json), Git blob `69e2f6a3360ac8717390d499121cd45db1f0de18`, records these complete original objects:

| Role | Retained complete object SHA-256 |
| --- | --- |
| Discovery | `bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d` |
| Pages | `e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7` |

Those old results do not qualify another caller or another physical ownership domain.

## Requests and exact-length state views

Discovery takes eight u64 header words `[1, op, low, high, M, R, 0, 0]`, then M canonical records of 24 bytes and R reservation records of 16 bytes. The request length is exactly `64 + 24*M + 16*R`. Operation 0 measures; operation 1 initializes. Its 32-byte reply is `[status, used, arena_count, free_pages]`, in full u64 words.

Measurement does not initialize metadata. Initialization must receive the exact measured `used` length, not a 4,096-byte capacity view. Its successful reply must agree with the measured extent, arena count, and page count.

The page allocator's exact 32-byte request is `[op, argument, 0, 0]`. Count is `[2,0,0,0]`; single-page allocation is `[0,1,0,0]`. The 1 means alignment in pages, not a batch of allocations. Its exact 24-byte reply is:

| Operation | Full reply |
| --- | --- |
| Successful count | `[0, free_pages, UINT64_MAX]` |
| Successful allocation | `[0, physical_address, arena_index]` |
| Refusal | `[status, 0, UINT64_MAX]` |

The u32 return and the complete reply both require verification. The allocator also requires an exact state extent: the last offset-table sentinel must equal the borrowed state length.

## Complete metadata structure

| Offset or region | Meaning |
| --- | --- |
| 0, 8, 16 | Magic `3544385890552728392`, version 1, arena count N |
| 24 through 24+8N | N+1 offsets |
| First offset | `32+8*N` |
| Last offset | Exact metadata `used` |
| Each arena's first 64 bytes | Eight u64 words: magic `3552580688320940353`, pages, base, reserved-prefix-page count, free pages, zero, zero, zero |
| After each arena header | `ceil(pages/8)` bitmap bytes |

Discovery initializes the reserved-prefix-page count to zero and the bitmap to zero. Arena offset 24 is not an allocation cursor. The original `toggle_page` changes one existing bitmap bit and the free-count word at arena offset 32; it preserves the reserved-prefix word and all other metadata.

The exact used size is `32 + 72*N + sum(ceil(P_i/8))`. A 4,096-byte physical allocation can contain the metadata, but only its measured prefix is a valid provider state view. The original claim validator also distinguishes that prefix from its official zero tail. Private staged tail bytes cannot silently be treated as an official canonical tail.

## Preserving the actual boot input

The actual boot root has 16,384 bytes. The canonical record count is at offset 48, module count at 56, canonical rows at 3,800 with stride 24, and module base/length rows at 10,032 with stride 16. The original admitted boot limits are 128 map rows and 64 modules. Both domain requests must retain every actual row, including reservations outside the selected domain.

The first reservation is the actual excluded prefix `[0,0xc01000)`; all module reservations follow. Thus R is module count plus one, and the request capacity is at most 4,176 bytes. Successful original boot admission remains an external prerequisite.

The full canonical third word must be retained. Its low 32 bits are type, bit 32 is enabled, and bit 33 is nonvolatile. Eligibility is enabled, type 1, and not nonvolatile. An enabled noneligible overlapping map record or any overlapping reservation blocks the interval. Disabled records do not supply eligible RAM. The original boundary sweep constructs continuous intervals before rounding to whole 4 KiB pages.

Changing honest low/high arguments is supported by this core. Inventing module records, projecting another allocator's ledger, or relabeling virtual addresses is not required and is not justified by this review.

## Bounded pair proposed by the author

The proposed half-open windows are `[0xc01000,0x2000000)` and `[0x2000000,0x4000000)`. They partition the old admitted global physical window. Their page capacities are 5,119 and 8,192. With the unchanged maximum of 32 arenas per core call, their metadata upper bounds are respectively 3,003 and 3,388 bytes. This is explicitly a pair of separately admitted 32-arena domains; it is not the old single-pool contract with a silently enlarged capacity.

The intended sequence in each private domain is measure, initialize the exact prefix, count, six separate allocations, then count. That is ten designed provider calls per domain and twenty per pair; no such call count has yet been observed for this new component.

Before public publication, verify every return, complete reply, and complete metadata transition. The six returned addresses and indices must identify exactly the six newly set bits; only the corresponding free-count words may change. The count must decrease by six. Addresses must be page-aligned, unique within their domain, and confined to its complete admitted arena geometry. The two complete arena sets are disjoint because they are confined to disjoint windows.

Both domains and the cross-domain conditions must pass before changing the public pair. Refusal may leave private scratch changed but must preserve the public pair. Replay must reproduce the complete immutable boot snapshot, both request streams, both pristine and claimed states, and all reply records; comparing only twelve chosen addresses is insufficient.

The proposed retained data already requires 41,120 bytes before replies and new headers: 16,384 boot bytes, two 4,176-byte requests, and four 4,096-byte metadata capacities. Full provider replies require another 512 bytes. A 32 KiB public pair cannot retain that inventory. The implementation author must specify honest extents and offsets and later bind their resident physical placement.

## Ownership and old-consumer boundary

Computing valid private metadata twice does not create two independent claims over real pages. The eventual physical entry must prove one exclusive boot admission before either domain has a consumer, and must prevent another live admission from reusing the same physical sets.

The original fixed-window wrapper, HKPMM receipt, user-memory claim, anonymous owner, and VM/usercopy assumptions remain unchanged. The old claim validator explicitly requires the original `0xc01000..0x4000000` window and original pristine-pool relation. The old anonymous owner accounts for its initial six pages plus its own live ledger as an exact set. Neither component automatically admits these new domain receipts. A new consumer contract must preserve each original provider's actual virtual-address and PTE checks; this review does not authorize a compressed or relabeled projection.

Still pending are native compilation and complete source/object/text binding, measured unchanged stack policies, independent normal-buffer execution, actual dual-context layout and page mappings, unique live physical ownership, CR3/task transition integration, and the default syscall lifecycle. Full Linux acceptance remains **HOLD**.
