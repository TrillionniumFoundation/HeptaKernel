# Native retained-image snapshot v1

This ordinary HIA component copies one 4 KiB code view and one 16 KiB data view into a fresh 24 KiB workspace. It establishes no physical ownership, changes no mappings and accepts no numeric physical addresses. Its two source views and one mutable output must be live, pairwise disjoint allocations held exclusively for the call.

## ABI and complete result

`native_task_pair_image_snapshot_v1(code:readbuf, data:readbuf, work:mutbuf) -> u64` uses six scalar ABI words in the Disjoint profile. Exact lengths are 4,096, 16,384 and 24,576 bytes. The export first validates all lengths, then checks every byte of work is zero, before performing any write.

| Status | Meaning | Preserved bytes |
| --- | --- | --- |
| 0 | Complete snapshot published | Both complete source allocations and every guard |
| -22, as a complete u64 | A length differs from its exact extent | All three complete roots and guards |
| -16, as a complete u64 | Any work byte was nonzero | All three complete roots and guards |

Length rejection precedes freshness rejection. A successful call cannot be reused even when both sources were zero: its nonzero published header makes the same allocation busy.

The work layout is:

| Offset | Length | Content |
| --- | --- | --- |
| 0 | 128 | Sixteen little-endian u64 header words |
| 128 | 3,968 | Reserved, remains zero |
| 4,096 | 4,096 | Complete code view |
| 8,192 | 16,384 | Complete data view |

The header words are `[HPSNAP01, 1, 24576, 20480, 4096, 8192, 4096, 16384, 5, 0, 0, 0, 0, 0, 0, 0]`. The magic is the little-endian value of its eight ASCII bytes and is stored last, after both copies and the rest of the header. Work is private throughout publication; the component supplies no concurrent-reader protocol.

## Actual native qualification

The unchanged compiler produced identical whole objects in two empty-PATH compilations. The qualified object is 6,872 bytes with SHA-256 `e8590dc6497965ee2ed10e1fd7144a4fa91b345bbbc42569979bafde40266173`. Its source is 6,130 bytes with SHA-256 `3c10a71bd8786b61646ec81a52bbb325e47ab837269fff1ef4c0c39625347d7b`.

The original admission gate accepted one closed object, one ABI record and zero external calls. The loader compared the complete loaded text before and after execution with the qualified object. The unchanged decoder and stack policy measured a 2,920-byte function bound and a required stack of 12,880 / 65,536 bytes, using the original factor of three and 4,096-byte reserve. Privileged instructions and privileged register references were rejected by the ordinary-code inspection.

There were 64 actual production calls: 18 successful snapshots, 30 complete nonfresh-work refusals and 16 exact-shape refusals. Inputs include deterministic random and structured byte patterns, full-u64 invalid lengths, dirty bytes at page and header boundaries, shape-before-freshness precedence, and a successful zero-image call followed by reuse of the exact same allocations. Each call records complete guarded input and output bytes, pointers, full-u64 return and immutable execution-trace row.

The additive saved replay reconstructs the complete ordered input matrix, checks every before/after byte and guard, rebinds whole object/ABI/loaded text and recomputes the original stack result. Seven deliberate mutations of saved-input identity, order, length and pointer geometry were refused. These seven are saved-evidence controls, not additional native subjects or compiled code mutants.

The initial R1 attempt failed while importing a missing original verification helper, before compilation and before any native subject call. Its failed receipt remains. R2 copied the exact eight verification support files identified by the already qualified planner R3 report; no admission or stack predicate was relaxed.

## Reproduction and limits

Run the native runner with the pinned Disjoint compiler, Core compiler, an exact support root and a new output directory:

```sh
python3 -I -S -B tests/test_task_pair_image_snapshot_v1_native.py --compiler DISJOINT --core-compiler CORE --support-root SUPPORT --output NEW_OUTPUT
python3 -I -S -B tests/verify_task_pair_image_snapshot_v1_saved.py --report NEW_OUTPUT/report.json --output NEW_SAVED_JSON
```

The author script reproduces the source and machine-readable ABI. The independent model specifies complete output bytes without calling the native implementation. The native qualification operates only on ordinary mapped buffers and does not establish a physical grant. Actual retained-image mappings and workspace authority are qualified separately by the 112-object boot experiment.

## Frozen receipts

- native: `/home/qq/heptakernel-cc6-image-snapshot-v1/native-r2/report.json`; 163958 bytes; SHA-256 `4df637a9ff4e6129649d9602af80f7da8a1bbab8fc3e7551316f39dc2e809f7d`.
- native_saved: `/home/qq/heptakernel-cc6-image-snapshot-v1/strict-saved-r2.json`; 2079 bytes; SHA-256 `d586a52010e9ce7a730cc5bd7a3cb80f63b48ec575205bd4664bf5fb90e56c03`.
- runtime: `/home/qq/heptakernel-cc6-image-snapshot-v1/runtime-r1/report.json`; 1746987 bytes; SHA-256 `63cb1a2307169a05293703683c0c65cf948c7bd201b133d3156f3323ec518ec5`.
- guests: `/home/qq/heptakernel-cc6-image-snapshot-v1/guests-r1/report.json`; 4849172 bytes; SHA-256 `8dba515280575d936bfd60b1d6c85db76837505cffcaf35145c26f771da1573e`.
- guest_saved: `/home/qq/heptakernel-cc6-image-snapshot-v1/saved-r1/report.json`; 1714 bytes; SHA-256 `59b4a6609f6f15e9f24bc0ff3b3b70ce98673164f13564f59f41e014243246f0`.
