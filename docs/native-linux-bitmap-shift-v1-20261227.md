# Native HIA Linux bitmap shifts — 2026-12-27

The four existing generic bitmap-shift exports now compile to native x86-64
objects and pass complete execution against their original catalog and
independent literal values. The HIA source is unchanged from main
`fe1b4cb0bfe16d129e6347696d6eb6258b207dff`. The accepted `native-r2` campaign
closes this component's ordinary-native execution gap.

## Actual execution

| Campaign | Actual subject calls |
| --- | ---: |
| Original 6,752 cases at eight byte alignments | 54,016 |
| Original 128 independent literals at eight alignments | 1,024 |
| Inaccessible source and destination: admission and empty-input paths | 288 |
| Read-only source with preceding and following inaccessible guard pages | 56 |
| Inaccessible source on accepted all-zero-output paths | 64 |
| **Correct-component total** | **55,448** |
| Separate compiled incorrect-provider witnesses | 16 |

The 55,040 ordinary calls comprise 26,112 successful returns and 28,928
encoded `EINVAL` refusals. Every export receives 13,760 ordinary calls and
every alignment receives 6,880. Complete source and destination allocations,
including both guards and untouched suffixes, are recorded before and after
each call. The ordinary stream retains 62,997,824 observed bytes.

Protected-memory calls run in a separate isolated process. The read-only
source checks use both ends of an accessible page bounded by inaccessible
pages. Accepted zero-output paths preserve their destination suffixes while
their source remains `PROT_NONE`. Inaccessible payloads have no invented byte
observations. All workers use Python `-I -S -B`, and call actual functions
from compiled HIA shared objects. Complete loaded text is checked against
immutable ELF text before and after the campaign.

## Preserved semantics and machine bounds

The exports are `native_linux_bitmap_shift_left32_v1`,
`native_linux_bitmap_shift_left64_v1`, `native_linux_bitmap_shift_right32_v1`
and `native_linux_bitmap_shift_right64_v1`. Each retains
`(readbuf, mutbuf, raw_shift:u64, raw_nbits:u64) -> u64`, six flattened
arguments, effect mask 14, no imports and no internal calls. The 32/64 labels
select numeric Linux word profiles; both execute on x86-64.

Generic right shift masks the source to the logical count before shifting.
Generic left shift retains padding bits in the final complete word and
truncates at the rounded physical extent. A left shift at least as large as
the logical count can therefore retain a nonzero result. The public
constant-count inline specialization remains a distinct upstream path.

Both raw scalar carriers are retained in full before their specified low-32
normalization. Empty counts, capacity and extent failures, `off == lim`
zero-output results and `off > lim` wrapper refusals preserve the original
admission order. Source and destination remain separate stable resident views.

| Entry family | Native body stack | Required capacity |
| --- | ---: | ---: |
| Left 32/64 | 2,856 bytes | 12,688 bytes |
| Right 32/64 | 3,160 bytes | 13,600 bytes |

The original `3 × (body + 8) + 4096` rule and 65,536-byte ceiling are unchanged.
Bounds are reconstructed from complete linked ELF text during saved replay.
The candidate contains 22,718 native text bytes. The accepted candidate and
five controls each compile twice to byte-identical objects and each pass a
separate native prelink gate: 12 subject compiler processes, six prelink
compiler processes and six prelink calls. Earlier attempts are excluded from
these accepted-campaign totals.

Five compiled incorrect implementations are detected: lost left carry (two
calls), unmasked right tail (two), rejecting an equal word offset (four),
using the full raw count (four), and using the full raw shift (four). These
16 calls remain separate from correct-component execution.

## Exact saved replay and review repair

A fresh process reconstructs the complete original catalog in order, including
labels, both full raw scalars, each offset and all byte observations. It also
reconstructs protected-memory inputs and the five control witness sequences.
A second process repeats this check while blocking subject compilation,
subject loading, every `ctypes.CDLL` call and every subprocess except the
pinned `objdump`. It passes using six static decoder processes and zero new
subject calls, compilations or library loads.

Independent review of the first reader found that malformed control results
could be counted as mismatches, and required dependency/receipt maps could be
emptied. The revised reader requires exact unsigned integer returns, canonical
hexadecimal byte strings and complete allocation extents before classifying
a control mismatch. It checks exact sets of 14 source inputs, 23 imported
modules, seven child processes and 147 campaign files, including a fixed set
of 18 mandatory files per build. Keys bind exact paths. Child process records
bind saved JSON, argument vectors, interpreter and stdout/stderr. Prelink
receipts, gate source/object/text, linker arguments and results are checked.

All 25 regression tests pass with zero skips. They reject malformed control
types/encodings, truncation, extra records, reordered or duplicate valid
records, changed raw high bits, altered guards, duplicate JSON keys, missing
maps and entries, foreign keys, redirected identities and changed child
arguments. A real isolated build copy with nine gate/link files and their
manifest entries deleted is rejected. The inherited common helper remains
unchanged; this component enforces the stronger mandatory-file contract.

The corrected reader was followed by a fresh complete `native-r2` build and
execution. The subject object is byte-identical across the reader revision.
The [initial independent findings](../validation/native-linux-bitmap-shift-v1-20261227/prior-reader-review.json)
and [closure record](../validation/native-linux-bitmap-shift-v1-20261227/reader-review-closure.json)
remain separate from the accepted r2 execution evidence.

## Reproduction and retained evidence

From a full checkout, use fresh absolute output directories:

```sh
make -f tools/linux_bitmap_shift_v1.mk test-linux-bitmap-shift-replay
make -f tools/linux_bitmap_shift_v1.mk restore-linux-bitmap-shift-tools \
  HIA_SHIFT_TOOLS=/absolute/fresh/shift-tools
make -f tools/linux_bitmap_shift_v1.mk test-native-linux-bitmap-shift \
  HIA_SHIFT_TOOLS=/absolute/fresh/shift-tools \
  HIA_SHIFT_OUTPUT=/absolute/fresh/shift-native
make -f tools/linux_bitmap_shift_v1.mk replay-native-linux-bitmap-shift \
  HIA_SHIFT_OUTPUT=/absolute/fresh/shift-native
```

The dedicated `linux-bitmap-shift-v1.yml` workflow uses these commands and
retains tools and execution artifacts on failure. These measured results are
from local execution; the workflow's addition does not assert remote CI success.

The [accepted report](../validation/native-linux-bitmap-shift-v1-20261227/report.json),
[fresh replay](../validation/native-linux-bitmap-shift-v1-20261227/saved-replay.json)
and [guarded replay with 25 tests](../validation/native-linux-bitmap-shift-v1-20261227/guarded-replay-and-controls.json)
are published with the [complete raw archive](../validation/native-linux-bitmap-shift-v1-20261227/raw-evidence.tar.xz).
The [manifest](../validation/native-linux-bitmap-shift-v1-20261227/archive-manifest.json)
and [full member verification](../validation/native-linux-bitmap-shift-v1-20261227/archive-verification.json)
retain every original path, size, mode and SHA-256. Historical absolute
dependencies are preserved under the archive's `original/` prefix. Restore
that historical layout only in a fresh isolated filesystem; the commands above
produce a new campaign at new paths.

Default kernel adoption, ordinary kernel consumers, concurrent ownership,
arbitrary-pointer or in-place interfaces, privileged execution and guest
execution remain separate integration work. This batch adds zero guest boots
and leaves full Linux acceptance at `HOLD`.
