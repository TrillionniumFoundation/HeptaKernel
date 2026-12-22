# Bounded getdents64 count perimeter

`src/ext2_dir_owned_count_budget.hepta` derives the existing User-view directory copy transaction with a distinct internal working budget. It fixes the syscall boundary at which an otherwise valid Linux count above 4096 would reach the resident owner unchanged and be rejected because the private output stage has only 4096 bytes.

The component has two new exports, `native_ext2_dir_owned_count_budget_begin` and `native_ext2_dir_owned_count_budget_copy`. Their roots, phases, imported providers and memory layout remain those of the published copyout transaction. The existing sources, owner ABI and default runtime are unchanged.

## Original count and internal budget

The raw x86-64 frame retains all 64 bits of incoming RDX at byte 88. Saved128 retains the same value at system byte 79176. Neither snapshot is normalized or replaced.

The syscall takes an unsigned-int count. The locked Linux implementation then assigns it to the signed `int count` member of `dir_context`, and `filldir64` compares a positive record length against that signed remaining count. The perimeter derives a separate budget:

```python
count32 = raw_rdx & 0xffffffff
budget = min(count32, 4096) if count32 <= 0x7fffffff else 0
```

This budget is written to owner request byte 40. The unchanged DIRENUM1 probe records that internal request in its full 128-byte snapshot and its `original_count` word. In this derived component, that protocol name means the original **internal stage budget** supplied to the owner. The CPU's original count remains available separately in both full register snapshots.

| Incoming RDX64 | Internal budget |
|---|---:|
| 0, or 2^32 | 0 |
| 24, or 2^32+24 | 24 |
| 4096, 4097, 8192 or INT_MAX | 4096 |
| 2^32+4096 or 2^32+4097 | 4096 |
| 0x80000000, UINT32_MAX or UINT64_MAX | 0 |

Zero and negative signed counts still call the original provider. They do not bypass FD validation, name validation, leading tombstones, cursor updates or EOF. A nonpositive candidate is published through the existing no-copy branch without planning or touching a user address. Thus an initial invalid FD remains EBADF; a valid directory with insufficient count can still advance to its first live entry and return EINVAL; EOF remains zero even with a null pointer.

Positive large counts use the existing bounded candidate of at most 4096 output bytes and 64 records. The small immutable-directory comparison is qualified separately below. This component does not claim that a single bounded candidate equals every large-directory Linux call with a much larger user count.

## Complete request binding

Only two HIA function bodies change. Successful begin captures and checks the complete original frame before calculating the budget. `doc_equal` independently recomputes that same budget from the complete saved count and compares **all eight** owner count bytes with its expected little-endian value.

The full 160-byte raw comparison is unchanged. The original saved-to-raw comparison still checks all 128 saved bytes. Owner bytes 8..127 remain checked, with exactly bytes 40..47 compared to the recomputed budget. Owner syscall number remains exact 217 and the original low32 selector is retained. The complete owner request must also equal the enumeration's retained request. Candidate admission and finalization continue to bind the owner request to the protocol's internal original_count.

This avoids accepting a request merely because its high count bytes happen to be zero. A different low budget, a nonzero high budget byte, a changed protocol count, or a change to any original count snapshot is rejected through the existing complete binding path. The new source test exercises these refusals with full retained roots.

The author pins the complete original copyout source, its author/ABI/build support/reference, its five HIA dependencies and the two complete locked Linux reference files. It checks the original author, derives the new source and requires a complete inverse back to the original 114660-byte HIA. All 34 functions remain present: 31 bodies are unchanged, the copy entry is renamed, and begin plus doc_equal contain the budget edits. All three imported calls remain real and unchanged. The complete derived build helper and independent reference also have reversible, enumerated edits.

## Entry and phase contract

Both exports have the same six-word signature:

```text
(raw: mutbuf160, system: mutbuf122880, owner: mutbuf1336192) -> u64
```

They retain User-view contract 4, effect mask 30 and a separate `.hia.uabi` table. Each of these imports has one actual relocation:

| Import | Parameters | Result | Effects |
|---|---|---|---:|
| native_ext2_dir_owned_field_plan | readbuf, readbuf, mutbuf | u64 | 14 |
| native_disk_init_usercopy_plan | readbuf, readbuf, mutbuf | u64 | 14 |
| native_disk_init_usercopy | readbuf, readbuf, mutbuf | u64 | 30 |

The actions remain COMPLETE=0, NEED_PROBE=1, NEED_REPLAY=2 and FATAL=3. A caller checks each distinct provider result. The normal path is begin, actual enumeration probe, copy, actual enumeration replay, then copy for final publication. A nonpositive probe goes directly to copy for publication. Encoded negative errno values and unknown positive results are not phase actions.

The original ordered writes remain previous d_off, inode, reclen, type, trailing NUL, then name body. Alignment padding is not copied. Each scalar is admitted as a complete field before the unchanged physical terminal runs. Completed records alone enter the replay prefix. Replay commits the authoritative filesystem cursor before the final independent d_off patch; a final copy fault retains that commit. Internal provider/terminal failures retain their original fatal classification.

## Memory and ownership scope

No 327-page workspace tail is consumed. All root sizes remain unchanged. New copyout state retains the already published system layout:

| System interval | Purpose |
|---|---|
| [0,65600) | Existing complete ordinary owners |
| [66016,70112) | Existing privileged transfer stage |
| [79136,79264) | Complete saved128 |
| [79264,79280) | Existing adapter request |
| [79280,79312) | Existing process state |
| [79448,79512) | Existing usercopy request |
| [79512,79704) | Existing usercopy plan |
| [80000,80320) | Ordered field plan |
| [80320,80448) | Copy control |
| [80448,80608) | Original raw160 snapshot |
| [81920,100480) | Complete 18560-byte enumeration authority backup |

The old path plan ends at 79960. The authority backup overlays iovec scratch only during an exclusive directory transaction. The isolated caller must own this system context across begin/probe/copy/replay/finalize, with no active legacy operation, iovec loan, exec operation, nested entry or concurrent owner/mapping mutation. The old canonical state at system byte 70112 is inactive in this profile.

The privileged terminal's plan, owners and stage roots still satisfy its original alignments, disjointness and resident physical bounds. In a guest, the large directory owner may occupy its separately reserved area, but the system roots used by the terminal must remain in the terminal's admitted kernel range. A root at 17 MiB cannot be substituted merely because the separate owner guest used that address.

The terminal validates actual CR3, PTEs and generation and performs its existing masked aligned 32-bit physical-alias accesses. This derivative does not add recoverable arbitrary page faults or establish exact fault footprints outside stable owned mappings. A real CPL3 capture and actual terminal execution require their own new guest observations.

## Source and execution evidence

The count32-only R1 component is retained as a historical compilation. It preserves low32 count capture but leaves the owner's4096 upper bound exposed; it is not the selected guest perimeter. Its two actual User-view compilations and separate saved readback remain distinct from this count-budget R2.

For R2, two genuine released User-view compiler invocations produced identical complete objects. A separate saved-report process revalidated the source closure, original compiler qualification, commands, streams, full object, metadata and relocations with zero additional compilations.

| R2 artifact | Bytes | SHA256 |
|---|---:|---|
| HIA source | 117623 | 49e44ec82a1700d7bb293968bf43bbdc02098c02ea58cfb5cfafbbde9e50aaee |
| ABI | 27777 | b8cbc3c3d1ef35c0f9739399eccb39e418d0d7ac4b9b6212549298c915679684 |
| Native object | 101648 | 3a07e809a5cee6fbb9f3e71291f0b356687e39b82337c215316124f84d125a8a |

The new 14-test source/refusal/model campaign passed, with all 171 snapshotted source files unchanged. It checks 16 explicit count vectors, complete raw/saved capture, seven count/snapshot binding refusals, small-directory large-count results, zero/negative/EOF/invalid-FD ordering, positive-budget copy-fault replay, complete inverse restoration and the inherited independent model campaign. These are Python/source controls, not native caller or guest calls. The new component receipts record two compiler invocations, zero native caller entries, zero privileged calls and zero guest executions.

The Linux count reference is the independently published 31-call cohort at commit 13594dc95118e546b5ddcc95022ea45d8c1693da, in [the count-budget host reference](../validation/linux-dirent64-count-budget-host-reference-20261222/README.md). It ran on AI395 Linux 7.0.0-38-generic. The earlier 55-call field/fault reference ran on Linux 6.18.64. Neither host is the locked Linux 7.3.10 source build; the project baseline is separately recorded as 7.3.4. The full locked readdir.c and fs.h identities used by this author are in its ABI pins.

## Reproduction

```sh
python3 -I -S -B tools/author_ext2_dir_owned_count_budget.py
python3 -I -S -B tests/test_ext2_dir_owned_count_budget.py --report /fresh/controls.json
python3 -I -S -B tests/ext2_dir_owned_count_budget_build_support.py \
  --user-views-compiler-dir /path/to/qualified-user-views \
  --output /fresh/count-budget-build
python3 -I -S -B tests/ext2_dir_owned_count_budget_build_support.py \
  --verify-report /fresh/count-budget-build/report.json
```

The existing structural observer in `tools/userviews_contract.py` checks the independent signatures, symbols and every declared caller relocation. A final guest must additionally bind the real ordinary providers, the separately qualified privileged terminal, all loaded text, unique providers, actual call displacements, preserved metadata, physical mappings and stack proof. The ordinary gate continues to reject the privileged format. No general mixed-profile native gate or default runtime adoption is claimed here.
