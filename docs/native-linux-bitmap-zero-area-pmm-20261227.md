# Native HIA Linux bitmap search and contiguous PMM — 2026-12-27

The 32-bit and 64-bit Linux zero-area search entries now compile and execute as
HIA native objects. The existing contiguous PMM caller uses their shared search
body while preserving its request/reply/state layout, complete bitmap checks,
claim publication and release validation. Generated HIA and ABI descriptions
are committed with the reproducible authoring script.

The Linux contract is pinned to `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` by the source lock. Both entries
normalize `nr` to unsigned int32; the failure result is `size`. PMM alignment
uses the physical page number, including the arena base.

## Actual execution

| Qualification | Result |
| --- | ---: |
| Donor calls, with complete allocation comparisons | 29,546 |
| Original contiguous PMM calls | 30,418 |
| Additional PMM byte-alignment calls | 48 |
| Protected-memory admission calls | 42 |
| Compiled incorrect implementations detected | 7 |
| Fresh subject compiler invocations | 18 |
| Fresh prelink compiler invocations | 9 |
| Native objects / native prelink gate calls | 9 / 9 |

The seven incorrect implementations execute 306 separate calls before their
first detected mismatch. Their calls remain separate from correct-component
totals. Each correct donor entry requires 18,304 stack bytes; the PMM entry
requires 33,760, under the unchanged 65,536-byte policy. Required capacity
includes the original threefold body allowance and 4,096-byte reserve. Every
subject object was compiled twice and compared byte for byte.

Four independent source/model tests and six saved-catalog refusal tests pass.
A separate process replays all 29,546 donor, 30,418 PMM and 48 alignment
records, plus the seven incorrect-provider traces. PMM replay reconstructs
the original fixed catalog and its stateful fragmentation/reuse sequences,
advancing from actual saved postimages. Reordered or duplicate valid outcomes,
truncation, extra records, foreign-state sequence restarts and changed actual
guard bytes are rejected.

Saved replay makes zero new subject calls, subject compilations or subject
library loads. It uses `objdump` to reconstruct stack bounds from immutable
ELF text. Worker subprocesses preserve `-I -S -B`.

## Reproduce

From the repository root, use fresh absolute output paths:

```bash
make -f tools/linux_bitmap_zero_area_v1.mk test-linux-bitmap-zero-area-models
make -f tools/linux_bitmap_zero_area_v1.mk restore-linux-bitmap-tools \
  HIA_BITMAP_TOOLS=/absolute/fresh/tools
make -f tools/linux_bitmap_zero_area_v1.mk test-native-linux-bitmap-zero-area \
  HIA_BITMAP_TOOLS=/absolute/fresh/tools HIA_BITMAP_OUTPUT=/absolute/fresh/native
make -f tools/linux_bitmap_zero_area_v1.mk replay-native-linux-bitmap-zero-area \
  HIA_BITMAP_OUTPUT=/absolute/fresh/native
```

The dedicated GitHub workflow runs the same commands and retains complete
artifacts on failure. The measured results above came from local execution.

## Evidence and integration

The exact original [native report](../validation/native-linux-bitmap-zero-area-pmm-20261227/report.json)
and separate [fresh replay](../validation/native-linux-bitmap-zero-area-pmm-20261227/saved-replay.json)
are published with a complete 3,790,292-byte raw archive. All 892 members and
36,040,581 uncompressed bytes have been independently reread and checked for
size, mode and hash. The archive preserves ordinary traces, protected-child
outputs, incorrect controls, ELF objects, linked text, the compiler capsule,
qualifications, execution dependencies and initial import failures.

Archive SHA-256:
`faffd0f524818aa4e9556dbf50205b349744fd2c14888dc5b242fda1c9360e8f`.
The member manifest preserves original execution paths. Restore them only in
an empty isolated filesystem when replaying the original reports.

This completes the ordinary native bitmap component and its contiguous-PMM
source caller. The campaign manipulates resident descriptor buffers. Default
kernel image adoption, physical page allocation and guest execution require
separate integration qualification. Full Linux inventory states and acceptance
`HOLD` remain unchanged.
