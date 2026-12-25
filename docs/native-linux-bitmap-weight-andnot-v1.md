# Bounded Linux bitmap_weight_andnot profiles

This is an unexecuted source candidate. It implements
`bitmap_weight_andnot` and `__bitmap_weight_andnot` from the pinned Linux
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete public
function, generic function, BITMAP_WEIGHT macro, and retained 36-file
definition closure are in the source lock. The new component has not been
compiled, interpreted, run natively, integrated with a default runtime, or
run in a guest.

## Public contract

The two exports are `native_linux_bitmap_weight_andnot32_v1` and
`native_linux_bitmap_weight_andnot64_v1`. Each receives
`(data:readbuf, raw_nbits:u64, raw_right_offset:u64)` and returns a u64.
The readbuf occupies two physical words, so the signature occupies four.
Both exports have read/trap effects (mask 10), no mutable root, and no
output-buffer index. The expected two-export metadata extent is 672 bytes.

The entire captured allocation is bounded by 8,192 bytes. After this
check, raw_nbits is normalized to its low 32 bits, as Linux unsigned int.
Normalized zero returns 0 without loading bytes and without checking the
right offset. Positive counts must not exceed 32,768. The two logical
views must each contain a complete Linux word-rounded extent:
ceil(n / W) * (W / 8), with W equal to 32 or 64. Each logical bitmap
therefore occupies at most 4,096 bytes.

The left view begins at byte zero. The right offset uses its complete
raw-u64 value, checked against the capture length before subtraction.
There is no low32 conversion of the right offset and no clamping.
Exact aliasing, partial overlap and disjoint views are all admitted
when their complete extents fit. The allocation remains unchanged on
success, zero, and refusal paths. Byte-addressed little-endian views are
an explicit numeric extension; the candidate does not claim an executed
C pointer-alignment or address-alias test.

A successful result counts positions i strictly below normalized nbits
where the left bit is one and the right bit is zero. High padding bits
do not count. The result can be any integer from 0 through 32,768.
Refusal returns unsigned 64-bit 18,446,744,073,709,551,594, the encoding
of -22; it is distinct from every admitted result.

## Implementation and limits

A 32-bit SWAR reduction is applied to four-byte lanes in both profiles.
The 64-bit profile retains its complete eight-byte-word admission even
when only four bytes of its last admitted word are needed by the
reduction. This does not impose a stronger input extent than Linux.

Each byte pair uses the already qualified same-width operations:
complement the right u8, AND with the left u8, then cast the result to
u64. This costs three instructions, the same as the static WeightAnd
donor's two casts followed by AND. It avoids the extra instruction per
byte that would overflow the fixed instruction budget. The complete
u8 guards and width-masked complement implementation are borrowed from
the already qualified Replace typed interpreter, while the direct
full-file inverse is against the actual qualified Predicates interpreter.

There are two functions, 38 blocks, and 278 static instructions.
The largest block has 16 instructions, 15 typed parameters and
16 physical words. There are no internal calls and no stores.

For positive n and k = ceil(n / 32), exact costs are:

| Quantity | Exact cost | Maximum |
|---|---:|---:|
| Instructions | 51 + 63 k | 64,563 |
| Blocks | 9 + 6 k | 6,153 |
| Byte loads | 8 k | 8,192 |
| Stores and internal calls | 0 | 0 |

The existing instruction limit 65,536 and block limit 8,192 are unchanged.
The maximum leaves 973 instructions and 2,039 blocks available. Zero costs
11 instructions; capture-cap refusal costs 6. Remaining admission
refusals cost 14, 23, 25 or 28 instructions and perform no byte loads.
The complete static proof checks both profiles over every positive
normalized count from 1 through 32,768.

## Independent evidence and future controls

The independent JavaScript reference calculations use three formulations:
individual bits, complete-profile BigInt words with Kernighan popcount,
and 32-bit SWAR lanes. Their agreement includes all 65,536 pairs of byte
values, all 65,536 low16 SWAR inputs, 320 tail-mask vectors, 220 complete
root cases, and 44 explicit literal cases. Twenty malformed JSON/domain
examples are rejected with their original strings retained.

The deterministic Python case generator has 2,042 original rows, 1,021
per export. A separate JavaScript transcription preserves their order,
labels and exact raw scalar values and compares all three formulations.
An eight-offset native route would contain 16,336 calls and 7,847,032
bytes of one-state complete allocations plus guards; these are planned
counts, not execution results or machine qualification.

The isolated Python controls define 20 future test methods and six
separate observation lists. They test profile word extents, full-u64
offsets, low32 count normalization, aliasing, tails, full-root immutability,
exact instruction/block fuel and one-short failures, two checked-shift
failures, strict typed parser cases, and exact Linux/source inverse
bindings. None of these Python methods has been run. The explicit
control-plan.json records the anticipated calls and six nonreturns;
future SOURCE20 must obtain actual process and counter evidence.

## Parent evidence and scope

Execution lineage uses actual Predicates R2:
HIA a6865a7734443644124991d39e1cc297070de9eb and native root
fbe1fb5a5487a596db57702d9f442903b2a3193d.
The qualified Replace native final is
ed0be84c6b796e2622083b532bc9845bbf7a9a15, with u8-operation source
e3fa80f234e1491eb87803385f0aa121d4a7d5a9.
Those parents qualify their own bytes only.

The static WeightAnd source 036f864cdab1583a20dc0907764779a711ac2af1
is an explicitly unexecuted structural donor. Its active frozen package
is unchanged. It supplies no execution qualification for this candidate.

Complete HIA, ABI, lock, interpreter, reference and cases inverses retain
their full exact parent texts or pinned whole-parent identities.
The source bundle is isolated: no shared runner, compiler, budget,
Makefile, global status file or main branch is modified.
