# Independent ext2 indirect review — 2026-12-11

**Result: PASS. No blocking source or evidence discrepancy found.** This is a new record of an independent review of frozen inputs; reviewed source and raw artifacts were not changed. Detailed machine-readable observations are in [independent-review.json](independent-review.json).

## Exact inputs

| Input | SHA-256 |
|---|---|
| [Formal host report](host-indirect-report.json) | `1301612a14ef3cc1d5991d24bce4a41a15bbcf0a9f1acea9b209caab66a1eb09` |
| [Formal guest report](guest-indirect-report.json) | `b88a3cf983f8dd28774b61b817905c4d43fc42c80f0b4d8c7d076b0ddb8bca24` |
| `src/ext2_readonly.hepta` | `bb09d10043b0bc4f664ab613094377d3f7deeeed92932948515e5babb11b8149` |

Reviewed feature commit: `d712b0d8856c48cb6ef5c628628a86b284f84e08`. The parser is byte-identical to the previously reviewed prototype. Only `map_block` and `read_preflight` changed; 17 other function bodies remain unchanged.

## Independent method and results

A separate Python standard-library decoder read the actual ext2 superblocks, group descriptors, inode/block bitmaps, directory entries, inode sizes and direct/single/double/triple pointer trees. No project expected-value or window helper was imported. It derived the requested contents from retained disks and independently derived the guest geometry request plans.

| Evidence | Independently checked |
|---|---|
| Host | 198 native calls; 192 spans; 3,364,728 file bytes and 288 stat bytes; all output capacities, untouched suffixes and guards |
| Guest | PC/Q35 × 1/2/4 KiB; six boots; 396 calls; 6,730,032 returned file/stat bytes |
| Guest complete observations | 13,492,896 output bytes before/after; 101,376 request-storage bytes; 25,165,824 snapshot bytes |
| Provenance rereads | Host: 10 source inputs. Guest: all 776 artifacts, 19 source inputs and 12 tools |

Host reference stdout also matched the independently decoded disks. Allocation bits, tree roles, payload locations and `i_blocks` agreed. Two native compilations, object/shared/mapped text, reference source/binary/libraries and compiler receipts were checked.

For every guest call, the actual ELF packet table and raw trace requests matched the independent request plan; complete outputs, results and guards matched the disk model. Six actual callee-save registers, CS/RSP/IF/DF and footer CR3/CR0/page-table bytes matched the admitted execution profile. All six disks were authored after all three boot ELFs were frozen; complete disk snapshots matched the retained disks.

## Native and physical bindings

Both ELF64 and ELF32 forms of all three geometry images contain the exact compiled native text. Actual `CALL rel32` targets, exported entries, return sites and `PT_LOAD` bytes were checked. Snapshot text is 32,411 bytes; parser text is 56,058 bytes, SHA-256 `18551f0ade03e5d4e5f6f9d299924e9bd5c0cb4d4a9c10c951a22dcb940107cd`. Full native text ranges and call addresses are retained in the JSON record.

The following half-open physical intervals are identical across the three geometry images and do not overlap:

| Region | Start | End, exclusive | Bytes |
|---|---:|---:|---:|
| PT_LOAD-0 | `0x100000` | `0x1175a4` | 95,652 |
| PT_LOAD-1 | `0x118000` | `0x15c1c0` | 278,976 |
| dma-with-canaries | `0x3fffe0` | `0x409020` | 36,928 |
| context-with-canaries | `0x4fffe0` | `0x500120` | 320 |
| output-with-canaries | `0x5fffe0` | `0x700045` | 1,048,677 |
| request-with-canaries | `0x71ffe0` | `0x7200a0` | 192 |
| snapshot-with-canaries | `0x7fffe0` | `0xc00020` | 4,194,368 |

The two load segments also contain the expected page tables, IDT and 256 KiB guarded stack. Their internal intervals were checked separately. Actual guest page-table observations matched the 32 MiB identity-mapping profile; boot memory ends at `0x15c1c0`.

## Source conclusions and regression change

Full-u64 tier/range calculations remain within supported geometry bounds. Each nonzero root, intermediate and data pointer passes existing allocation admission; zero pointers end the corresponding zero subtree before further dereference. The complete selected read is preflighted before any output copy under the existing immutable-image contract. The directory search cap remains `(12 + block_size/4) * block_size`.

The old double-tier refusal expectations correctly become successful content checks: 17 bytes at the double-tier boundary, and 21 bytes spanning the single/double boundary. The fixture contains both slices; the latter retains capacity 32 and verifies the untouched remainder.

## Linux size policy and limits

Pinned local Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `fs/ext2/super.c` SHA-256 `66ded1d137bf973474bc4dec4d4014c18615bda9e3fa10e62a97df36e27ffdce`, was read directly from Git objects. Its `ext2_max_size`/`s_maxbytes` policy differs from structural tree capacity at 4 KiB:

| Block size | Raw tree bytes | Pinned x86-64 Linux `s_maxbytes` |
|---|---:|---:|
| 1,024 | 17,247,252,480 | 17,247,252,480 |
| 2,048 | 275,415,851,008 | 275,415,851,008 |
| 4,096 | 4,402,345,721,856 | 2,196,873,666,560 |

The large sparse windows qualify structural parsing. They do not establish Linux maximum-file-size equivalence or all Linux behavior for externally authored oversized inodes.

The new indirect guest uses direct CPL0 calls. This review does not qualify real SYSCALL/CPL3 execution, a mounted filesystem, default-kernel integration, persistent writes, concurrent mutation/SMP, DMA release, or expanded directory traversal. Allocation admission and preflight-before-copy were reviewed structurally; no malformed-metadata campaign, new provider invocation or VM rerun was performed.
