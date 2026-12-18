# Linux fixed-word Jenkins hashing in HIA

The component implements the three fixed-word interfaces from the pinned Linux
`include/linux/jhash.h`: `jhash_3words`, `jhash_2words` and `jhash_1word`.
The implementation is HIA source with six functions, six blocks and 57 typed
operations. This checkpoint records source and ABI contracts; compilation,
native execution and kernel-caller adoption are pending.

| HIA export | Logical arguments | Result | Effect mask |
| --- | --- | --- | ---: |
| `native_linux_jhash_3words` | `u32 a, u32 b, u32 c, u32 seed` | `u32` | 8 |
| `native_linux_jhash_2words` | `u32 a, u32 b, u32 seed` | `u32` | 8 |
| `native_linux_jhash_1word` | `u32 a, u32 seed` | `u32` | 8 |

## Arithmetic contract

For the selected word count `N`, initialization is
`wrap_u32(seed + 0xdeadbeef + 4*N)`. Each of the three state words receives
this initial value; absent input words are zero. Every export runs the complete
seven-step Linux final transformation exactly once.

All additions and subtractions wrap at 32 bits before the next rotation.
The fixed rotation distances are 14, 11, 25, 16, 4, 14 and 24.
The rotate helper widens the left operand to `u64`, performs its checked
left shift and narrows to `u32` before combining the right shift. The
largest widened intermediate is below `2^57`; all right-shift distances
are between 7 and 28. The declared trap effect accounts for checked shift
operations in the HIA instruction profile.

The source directly calls a shared private initialization/final helper.
Its final and rotate bodies are the complete already-reviewed jhash2 bodies
with private function names changed. The new source-construction record
retains the complete old/new helper bytes and the exact Linux word-helper
fragment.

## ABI and reference

The intended native target is System V AMD64 with the repository's link-views
scalar ABI. The three-word arguments occupy EDI, ESI, EDX and ECX; two-word
and one-word variants use the corresponding shorter register prefixes.
The logical result is the complete `u32` hash. Native validation will also
check the emitted return carrier.

The expected `.hia.abi` contains three 320-byte export records plus its
32-byte header: **992 bytes**. The export order above corresponds to symbol
indices 2, 3 and 4. Each export has zero external call sites, while the
source has eleven private calls. There are no imports or borrowed resources.

The reference header includes the existing fixed jhash2 reference adapter
and appends the complete unchanged Linux `__jhash_nwords` and three public
word-helper bodies. Source credits and exact integer-width assertions are
retained through that include. The source baseline is
[Linux 7595a62d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jhash.h).

## Validation requirements

The next acceptance checks bind the complete source, compiler identity and
metadata; compare both original compiler outputs; exercise all three native
exports against the unchanged Linux helpers and independent bit arithmetic;
check initialization-length offsets, wrapping boundaries and negative controls;
and compare the complete linked HIA text and metadata. Ordinary-library
adoption has its own bounded build entry after native qualification.

[ABI contract](../compatibility/linux-jhash-words-abi.json) and
[source construction](../validation/linux-jhash-words-source-8180/source-relation.json)
record the exact frozen inputs.
