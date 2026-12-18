# Linux fixed-word Jenkins hashing in HIA

The component implements the three fixed-word interfaces from the pinned Linux
`include/linux/jhash.h`: `jhash_3words`, `jhash_2words` and `jhash_1word`.
The implementation is HIA source with six functions, six blocks and 57 typed
operations. Two original HIA compilations produced identical objects, and the
finite native validation passed all 56,832 calls. The complete linked HIA text
and ABI metadata match that object. Kernel-caller adoption remains pending.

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
The logical result is the complete `u32` hash. The native fixture observed the
entire 64-bit RAX carrier and required the exact zero-extended reference value
for each of its 56,832 calls.

The expected `.hia.abi` contains three 320-byte export records plus its
32-byte header: **992 bytes**. The export order above corresponds to symbol
indices 2, 3 and 4. Each export has zero external call sites, while the
source has eleven private calls. There are no imports or borrowed resources.

The reference header includes the existing fixed jhash2 reference adapter
and appends the complete unchanged Linux `__jhash_nwords` and three public
word-helper bodies. Source credits and exact integer-width assertions are
retained through that include. The source baseline is
[Linux 7595a62d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jhash.h).

## Observed validation

Two original HIA compiler invocations produced the identical 4,400-byte object.
Its complete text is 2,554 bytes, with 992 bytes of ABI metadata, three exports,
no imports and no external relocations. The source-predicted metadata and full
canonical ELF layout match the saved object.

One GCC build and one native invocation exercised 18,944 input vectors across
all three exports: **56,832 complete HIA returns**. Each return matched the
unchanged Linux fixed-word helper, Linux word-array `jhash2`, and a separate
bitwise arithmetic oracle. The corpus includes boundary words/seeds, walking
bit patterns and a fixed pseudorandom sequence. Eight negative controls detect
incorrect initialization lengths, ignored seeds, word order, omitted final
mixing, wrong lane initialization, a changed rotation and nonzero upper carrier
bits. These controls test the oracle; they are not extra HIA invocations.

The entire 286-byte output equals the frozen expectation, including its final
newline, with fingerprint `de309fa4c364322c`. Both native build and execution
returned zero, emitted no stderr and left no owned child process. A separate
saved-byte check matches all 2,554 HIA text bytes and all 992 metadata bytes in
the resulting native executable and checks its non-executable stack.

The [original native report](../validation/linux-jhash-words-source-8180/actual-native/report.json),
[original execution receipt](../validation/linux-jhash-words-source-8180/actual-native/original-execution.json)
and [complete linked-byte check](../validation/linux-jhash-words-source-8180/actual-native/root-linked-byte-review.json)
retain those observations. Complete scene archiving is being sealed separately
from the already retained original report, native bytes and output. No subject
invocation is replayed for that data-only step.

The ordinary hash inventory binds this source/object for a separate library
build; that build has not run. This finite component result does not qualify
live kernel callers, other architectures or every possible input combination.

[ABI contract](../compatibility/linux-jhash-words-abi.json) and
[source construction](../validation/linux-jhash-words-source-8180/source-relation.json)
record the exact frozen inputs.
