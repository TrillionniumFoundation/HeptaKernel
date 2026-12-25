# Bounded Linux bitmap_fold numeric profiles

This isolated candidate implements the value semantics of the pinned Linux
`bitmap_fold` in 32-bit and 64-bit unsigned-long profiles. It has not been run
through the HIA VM, compiler or native runner. The existing kernel, allocator,
source modules, runtime registration and default build targets are unchanged.

## Original semantics and captured ABI

The complete Linux files are pinned at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The function is in the
`CONFIG_NUMA` region of `lib/bitmap.c`, lines 722–733. It returns immediately
when `dst == orig`; otherwise it clears the complete destination word prefix,
then repeatedly calls the live `find_next_bit` and sets `oldbit % sz`.
Every next scan starts after the preceding source index. Later reads can see
earlier overlapping writes. A write to an already-scanned index does not
restart the scan.

The two exports take one exclusively borrowed mutable byte arena, two complete
unsigned64 byte offsets, and two complete unsigned64 scalar carriers:
`(arena, destination, source, raw_size, raw_nbits)`. Their metadata is
`[7,1,1,1,1]`, six physical words, effect14, with output root0. The scalar
carriers remain recorded in full; size and count use their unsigned-int low32
values. Offsets are neither packed nor truncated.

The capture cap is 8192 bytes, sufficient for two disjoint 4096-byte prefixes.
After that cap, exact alias and zero count succeed without access, including
wide or out-of-extent offsets. Every nonalias positive-count call requires
`nbits <= 32768` and independently admits both complete
`B = ceil(nbits / W) * (W / 8)` byte prefixes using wide arithmetic. Output
padding through B is zero, and bytes outside the destination prefix remain
unchanged. The little-endian byte-access implementation supports real
unaligned overlap as a numeric extension; portable misaligned C pointer
behavior, sanitizer effects and atomic concurrency are not claimed.

A zero size is not categorically rejected. If the post-clear logical source
is empty, the C loop performs no modulo and clearing succeeds. A surviving set
bit would reach undefined C modulo by zero. This wrapper detects that case
before any store, returns encoded EINVAL, and preserves the complete arena.
All other admission refusals also preserve it. Success is 0; the added refusal
status is `18446744073709551594` (signed -22).

## Optimized live-overlap implementation

The first direct live-bit baseline is preserved with its complete inverse
lineage. Its full-domain cost exceeded the existing VM fuel. It is not an
execution candidate. The optimized HIA keeps the same domain and budgets.

Initial destination clearing leaves one byte-aligned interval of original
source seeds. Backward overlap removes a prefix; forward overlap leaves a
prefix. Positive size at most 64 folds 64-bit chunks using repeated right-shift
ORs, rotates each chunk by its original position modulo size, and accumulates
the result before clearing. Larger sizes use continuous bit spans grouped by
output residue windows. Seed bytes lie outside the cleared destination, so a
completed output window cannot corrupt a later seed window.

For forward overlap let `d = 8 * (destination - source)`, with `0 < d < N`.
After folding the surviving seeds into A, set `g = d % S`, `t = N - d` and
`P = min(S, t + g)`. Only newly reachable forward feedback is restricted by P.
The original A is retained in full. After forward propagation, the wrap-back
segment is ORed once; it cannot be propagated again through already-scanned
source positions. Small g closes one byte before passing its carry. Larger g
reads live source bytes and delays the carry so future feedback is not cached
prematurely.

Important complete-root examples, both word profiles:

- D1/O0/N15/S7, original source bit3: destination low seven bits become 0x79.
  A fixed-point algorithm would incorrectly produce 0x7f.
- D2/O0/N17/S15, original source bit14: g1/t1/P2, but seed residue14 must remain.
  P limits newly created feedback, not the original folded seed set.
- D1/O0/N17/S17, original first byte0x81: the destination begins
  `81 81 01`; the last byte is masked to the logical count.
- Size 0 with a source emptied by destination clearing succeeds. Size 0 with a
  surviving logical seed refuses before any store.

For S >= N, mapping each bit to itself is implemented by a live byte copy after
clearing, with a masked last byte. This path deliberately preserves overlap
feedback and does not use a snapshot or memmove.

## Source shape and unchanged limits

The optimized file has 19 functions, 135 blocks and 792 static instructions.
The maximum block signature is 15 typed parameters and 16 physical words.
Its acyclic helper graph has at most 4 active frames. The original 65536
instruction /8192 block fuel, compiler16 parameter caps and source byte/line
limits remain unchanged. The checked-shift contract checks the shift count,
then truncates the result to its unsigned width; it does not reject shifted
out high bits. The separate peer evidence pins the actual locked runtime,
native lowerer and selfhost generator. It does not claim to have recovered the
lock's unavailable candidate compiler body or to have executed a compiler.

The conservative full-domain envelopes are 64273 instructions and 8047 blocks.
They are derived from the actual optimized block bodies and integer-rational
bounds over all large-size classes. These are upper envelopes, not actual
measurements or a claim that the envelope coordinates form an attainable
physical-offset tuple. The complete cost checker and proof are included.

## Independent reference and controls

The reference follows full-word live `find_next_bit` and full-word set
operations on a separate result arena. It neither imports nor interprets HIA.
Independent JavaScript word-search, live-bit, closed-feedback and optimized
arithmetic models supply the frozen complete-root literal facts.

The 20 source controls are at `tests/test_linux_bitmap_fold_v1.py`. They cover
the 2618 deterministic corpus rows; 128 literal observations at eight guarded
offsets; whole-prefix admission; raw64 carriers; size 0; all optimized routes;
the full32768 domain; exact fuel and checked-shift refusals; 18 typed semantic
mutants; 16 parser refusals; and strict observer/type negatives. The observer
replays every load and store in order, checks whole arena and guards, and
derives instruction counts from actual block visits. A semantic mutant must
return normally with a different full result. Exceptions do not count as a
caught semantic mutation.

Planned six-list rows are 2618/1024/180/18/16/122. Planned counters are 37 parses,
3846 calls and 3840 returns. The difference is six controlled nonreturns:
two instruction-fuel, two block-fuel and two checked-shift refusals. No
counter is reset or padded; exceptional counter deltas are retained. These
numbers describe the unexecuted suite, not source qualification.

The source-only command, after a separate approved isolated preparation, is
`PYTHONPATH=tests python3 -m unittest test_linux_bitmap_fold_v1.FoldControls`.
It is not connected to all/test/native or any existing host entrypoint here.
An ordinary native adapter, source-only qualification, native build, HOST and
SAVED phases would each need their own later exact inputs and release.
