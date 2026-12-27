# Single-owner native HIA bitmap shifts — 2026-12-27

Four new HIA leaf exports implement the generic Linux bitmap-shift value
profile with **one mutable span serving as both source and destination**.
They compile and execute as x86-64 machine code. The accepted `native-r2`
campaign contains 55,616 correct-component HIA calls, 55,040 separate C-oracle
calls and 18 calls to five independently compiled incorrect HIA providers.
All 30 replay regression tests pass with zero skips.

The previously published separate-source shift implementation and its R2
evidence are unchanged. This batch closes its excluded `dst == src` case with
a new interface; it does not change the old interface's ownership contract.

## Interface and admission

The exports are:

| Export | Generic operation | Numeric word profile |
| --- | --- | ---: |
| `native_linux_bitmap_shift_inplace_left32_v1` | left | 32 bits |
| `native_linux_bitmap_shift_inplace_left64_v1` | left | 64 bits |
| `native_linux_bitmap_shift_inplace_right32_v1` | right | 32 bits |
| `native_linux_bitmap_shift_inplace_right64_v1` | right | 64 bits |

All four have `(data:mutbuf, raw_shift:u64, raw_nbits:u64) -> u64`, parameter
codes `[7,1,1]`, effect mask 14 and four flattened register words. There are
no imports or internal calls. Both numeric profiles execute on x86-64; no
32-bit native ABI is claimed.

The caller supplies a stable, exclusively owned resident mutable byte span.
Its length must be at most 4,096 bytes. Both raw carriers are normalized to
their low 32 bits. After the length cap, a normalized zero count returns zero
without any access and ignores the shift. A nonzero count must be at most
32,768. Its complete rounded-word extent must fit the span, and
`floor(shift / word_bits) <= ceil(nbits / word_bits)` must hold.

Every admission check finishes before the first load or store. Refusal
returns encoded `EINVAL` (`18446744073709551594`) and preserves the entire
allocation. Success changes exactly the rounded full-word prefix and
preserves the remaining span bytes and both allocation guards. The
`off == lim` boundary succeeds with a zero prefix; `off > lim` is refused.

The [ABI contract](../compatibility/native-linux-bitmap-shift-inplace-v1-abi.json)
records these rules and the source identities. The deterministic author checks
the complete HIA, ABI JSON and C-oracle source bytes before execution and replay.

## In-place traversal and Linux semantics

Left shift visits destination bytes from high addresses to low addresses.
Each iteration saves the next lower source byte before writing the current
destination. That saved byte becomes the following iteration's current
source. Only after the copy has finished does it zero the low prefix. Right
shift visits low addresses first, saving the next higher source byte before
writing and clearing its high suffix after copying. Neither implementation
copies the entire buffer or uses a second source view.

The direction matters when a byte or word offset is nonzero. Reusing the old
separate-source forward left traversal or backward right traversal with one
mutable root destroys source bytes that later iterations still need. Both
incorrect traversals are compiled as negative controls and are detected.

The original [Linux source lock](../compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json)
binds `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including
the exact generic definitions in `lib/bitmap.c`:

| Definition | Exact extracted definition SHA-256 |
| --- | --- |
| `__bitmap_shift_left` | `6c4a56ab0bea8b153473e13e3ed10ec8de72ddf21d003cdf4944421548196a13` |
| `__bitmap_shift_right` | `373f9dd7ea8f30b151f03294092cc8e332c95926d7e4d8043af7fc770fb79084` |

Generic left shift retains padding bits in the final complete source word
that remain inside the rounded destination extent. It does not apply a final
`nbits` mask. Therefore a left shift equal to or greater than the logical bit
count can still produce a nonzero padded result. Generic right shift masks
the original logical tail before shifting, so those high source bits cannot
enter the result. The public constant-count inline left specialization is a
different upstream path and is not substituted for the generic profile.

The original bound on word offset and cap-first zero-count rule are wrapper
extensions that avoid unsafe upstream pointer domains. Concurrent mutation,
arbitrary pointer validity, device memory and fault recovery remain outside
this resident-span contract.

## Measured native execution

| Accepted R2 campaign | HIA subject calls | Separate C calls |
| --- | ---: | ---: |
| Original 6,752 input cases projected onto their source snapshot, at offsets 0–7 | 54,016 | 54,016 |
| Original 128 independent literal prefixes with the source suffix preserved, at offsets 0–7 | 1,024 | 1,024 |
| `PROT_NONE` mutable span, invalid admission or normalized empty count | 320 | 0 |
| Writable span at both boundaries of a page between inaccessible pages | 256 | 0 |
| **Correct-component total** | **55,616** | **55,040** |
| Separate compiled incorrect-provider witnesses | 18 | 0 |

The projection supplies the original captured source bytes as the complete
initial mutable span. It retains all original labels, order, raw carriers
and alignment choices. Original destination-only contents are not treated as
input to the new single-span interface. Independent literal prefixes retain
their locked value, while the suffix now belongs to the same source snapshot.

The ordinary HIA stream contains 26,112 successful returns and 28,928 encoded
`EINVAL` returns. Each export receives 13,760 ordinary calls, and each byte
alignment receives 6,880. The ordinary records retain 64,872,320 observed
before/after bytes across the separate HIA and C allocations, including both
guards and untouched suffixes.

The C oracle is generated from the two locked definitions by replacing only
their unsigned-long numeric type and function names for the 32/64 profiles.
The generic loop bodies are retained. A bounded C wrapper copies bytes into
an aligned word array, calls the generic function with **that same array as
both `dst` and `src`**, and returns the rounded prefix. This test-only C array
does not appear in the HIA implementation. The C results are compared with
the independent complete-integer reference and the actual HIA results.
Each recorded preimage and postimage comes from its own actual allocation.

All workers use Python `-I -S -B`. Loaded HIA text and loaded C-oracle text are
checked against their complete ELF text before and after the ordinary
campaign. Protected calls execute in a separate process. Inaccessible
payloads have zero claimed observed bytes; accessible guard-page cases retain
the complete page before and after the actual call.

| Native entry family | Body stack | Required capacity |
| --- | ---: | ---: |
| Left 32/64 | 2,744 bytes | 12,352 bytes |
| Right 32/64 | 3,288 bytes | 13,984 bytes |

The existing `3 * (body_bytes + 8) + 4096` rule and 65,536-byte ceiling remain
unchanged. Saved replay reconstructs stack bounds from linked machine text.
The candidate contains 23,170 text bytes and 1,312 ABI metadata bytes. Its
source SHA-256 is
`9dc506e4662881651ecea18f237bcfe0b7ab1c2d14e49863a0444edd29fc2554`.

Candidate and five incorrect providers each compile twice to byte-identical
objects and pass an independent prelink gate. Accepted R2 therefore contains
12 HIA subject compiler invocations, six gate compiler invocations, six
prelink calls and one separate C compiler invocation. The initial compile
probe and first campaign are excluded from these totals.

The five incorrect providers are destructive forward left traversal (two
witnesses), destructive backward right traversal (two), missing right-tail
mask (two), full-width rather than low-32 carriers (eight), and mutation
before admission refusal (four).

## Saved replay and retained evidence

The reader requires exact sets of 19 source inputs, 26 imported modules,
seven native child processes and 153 campaign artifacts. Each HIA build
requires the same fixed 18 files as the prior hardened shift reader. Six C
oracle artifacts are mandatory. File keys bind exact canonical paths and
current SHA-256 identities. Every child argument vector, executable identity,
stdout, stderr and stored process record is checked. C compiler arguments,
the locked C source, HIA prelink receipts, linked text and measured section
lengths are reconstructed and checked.

The 30 regression tests reject incomplete, reordered or duplicate traces;
changed raw high bits; bool/float returns; malformed memory encodings;
altered HIA or C guards; duplicate JSON keys; empty or missing obligations;
foreign keys; redirected paths; changed worker arguments; omitted C evidence;
changed C compiler arguments; incomplete campaign schemas; and fabricated
section lengths. A real temporary build copy with nine gate/link files and
their manifest entries removed is also rejected.

A fresh process passes complete saved replay. Another replay passes while
HIA and C compilation, subject loading, oracle loading and every `ctypes.CDLL`
call are blocked. Only the six pinned `objdump` processes that decode the
HIA builds are allowed. It makes zero new HIA or C calls.

The [accepted report](../validation/native-linux-bitmap-shift-inplace-v1-20261227/report.json),
[fresh replay](../validation/native-linux-bitmap-shift-inplace-v1-20261227/saved-replay.json)
and [guarded replay with 30 tests](../validation/native-linux-bitmap-shift-inplace-v1-20261227/guarded-replay-and-controls.json)
are retained with the
[raw evidence archive](../validation/native-linux-bitmap-shift-inplace-v1-20261227/raw-evidence.tar.xz).
Its [manifest](../validation/native-linux-bitmap-shift-inplace-v1-20261227/archive-manifest.json)
and [member verification](../validation/native-linux-bitmap-shift-inplace-v1-20261227/archive-verification.json)
record every archived path, size, mode and SHA-256, followed by complete
member readback. Historical absolute paths are retained under `original/`.
Restore that layout only inside a fresh isolated filesystem. A matching host
Python/runtime and GNU tool environment are still required; the archive is
execution evidence rather than a complete operating-system image.

## Reproduction

From a full checkout on Linux x86-64 with Python, a C compiler and GNU binutils:

```sh
make -f tools/linux_bitmap_shift_inplace_v1.mk test-linux-bitmap-shift-inplace-replay
make -f tools/linux_bitmap_shift_inplace_v1.mk restore-linux-bitmap-shift-inplace-tools \
  HIA_SHIFT_INPLACE_TOOLS=/absolute/fresh/shift-inplace-tools
make -f tools/linux_bitmap_shift_inplace_v1.mk test-native-linux-bitmap-shift-inplace \
  HIA_SHIFT_INPLACE_TOOLS=/absolute/fresh/shift-inplace-tools \
  HIA_SHIFT_INPLACE_OUTPUT=/absolute/fresh/shift-inplace-native
make -f tools/linux_bitmap_shift_inplace_v1.mk replay-native-linux-bitmap-shift-inplace \
  HIA_SHIFT_INPLACE_OUTPUT=/absolute/fresh/shift-inplace-native
```

The dedicated workflow performs these steps and uploads tools and evidence
on failure as well as success. The reported results are measured local runs;
adding the workflow does not assert that remote CI has already passed.

The new exports are ordinary native leaves. A kernel owner/consumer adapter,
default-runtime adoption, concurrent ownership and privileged guest execution
remain integration work. This batch adds zero guest boots and leaves full
Linux acceptance at `HOLD`.
