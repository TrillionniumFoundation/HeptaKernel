# Linux LP64 bitmap search: source proof

## Scope and fixed source

The candidate `src/linux_find_bit.hepta.in` implements the exported Linux
`_find_first_bit`, `_find_first_zero_bit`, `_find_next_bit`, and
`_find_next_zero_bit` operations in the existing
`hepta.hia.program.link-views.v1` profile. The fixed Linux source is
`gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:lib/find_bit.c`;
the exact complete functions and their macro dependencies are in the source
relation, together with `include/linux/find.h`, `include/linux/bitmap.h`,
the generic `__ffs`, and the x86 LP64 width declaration.

The C data model is unsigned 64-bit long on little-endian x86_64.
The HIA public buffer occupies a pointer and a byte-length register. This is
an explicit borrowed-view ABI adaptation, not binary interposition for an
unmodified two/three-argument Linux C caller. A caller must keep the accessed
bytes alive and stable for the entire call. Read-only aliases are allowed.
No mutable borrow, allocation, returned view, retained pointer, atomic load,
or concurrent snapshot is introduced.

The source has seven functions, twenty blocks, fifty-eight typed operations,
twenty terminators, six private calls, one byte-load instruction, and no
imports or stores. Four export records give 1,312 predicted metadata bytes.
Each export has effect mask10 (read2 + trap8), result type1, contract1, and
parameter codes [6,1] or [6,1,1]. Export metadata call counts are0 because
the six calls are resolved private calls, not imports.

## Operational correspondence to the complete Linux definitions

Write U=2^64, W[j] for the unsigned value of the eight bytes in word j,
n for size, s for offset, and q=0 for a set-bit search or U-1 for a clear-bit
search. Arithmetic below is modulo U wherever the original unsigned C
operation is modulo U.

The four public wrappers select s=0 for first searches, and q=0 or U-1.
The private scanner starts with the exact C test s>=n. If true, it returns n
before any byte load. This covers size0 and every offset at or beyond size,
including the high half of the unsigned domain. Its initial word index is
s>>6, and the first mask is (U-1)<<(s&63). The fetched candidate is
(W[index] xor q) & mask.

If the candidate is nonzero, the least-set-bit helper returns its lowest
set position k, and the scanner returns min((index<<6)+k,n). Otherwise the
scanner calculates next=index+1, tests (next<<6)>=n, and either returns n
or visits that word with an all-ones mask. These are exactly the expression
order and unsigned operations of FIND_NEXT_BIT with the identity MUNGE.
The complement q=U-1 is exactly bitwise complement of a full unsigned long.

FIND_FIRST_BIT at size0 performs no load. At positive size it visits word0,
then tests the same next word base after each zero word. Thus using the
next-search core with offset0 has the same sequence of fetched words and
same final min operation as the first-search macro. No source function,
macro arm, tail clamp, or unsigned offset check is omitted.

This operational correspondence is stated for C executions whose actual
word accesses and pointer arithmetic are defined and whose fetched words
remain stable. HIA view bounds provide their existing trap behavior for a
missing byte; C has no corresponding defined invalid-pointer result.

## Shift and wrap semantics from the original producer

The frozen original generator `generate_hia_selfhost.py` (5a509c2592420c6fcb869be2dc41da2e1630a419)
implements int.shl.checked/int.shr.checked by comparing the shift count
against integer_width(type), emitting UD2 for count>=width, then using the
hardware SHL/SHR and normalize. It does not reject nonzero high bits shifted
out. The unchanged scalar/views overlays preserve this arithmetic path.

Every candidate shift count is 1,3,6, a byte-load shift8*i with i in0..7,
or s&63. All are below64. In particular, advance_next_index<<6 deliberately
has unsigned wrap semantics. The candidate does not turn that operation
into checked multiplication or silently alter the Linux continuation test.

## Byte-load lemma

In linux_find_read_word, after i iterations, 0<=i<=8 and the accumulator is
the sum of byte[j]*2^(8*j) for 0<=j<i. Those byte contributions occupy
disjoint bit lanes, so bitwise OR equals that sum. The loop tests i<8 before
each load. The shift is at most56; the i increment is at most8. At i=8 the
returned value equals the little-endian unsigned long represented by the
complete eight-byte word.

For an initial word index <=2^58-1, byte offset index<<3 is at most2^61-8,
so adding byte positions0..7 does not wrap. Later pointer-range obligations
are the original C caller's valid-object obligation; the HIA readbuf never
authorizes reading beyond its admitted extent.

The helper body is copied from the already fixed
linux_percpu_counter_read HIA word reader, changing only its private
function name. The source relation records the complete before/after text.

## Least-set-bit loop

The helper is called only for candidate!=0. Let C be that original nonzero
candidate. At probe index k, the current word is C>>k, all original bits
below k are0, and the current word is nonzero. Initially k=0.

If the low bit is0, k cannot be63: a nonzero 64-bit value with all lower63
bits zero has bit63 set. Shifting right by1 and incrementing k therefore
preserve the invariant and leave k<=63. If the low bit is1, bit k of C is1
and all earlier bits are0; returning k identifies the minimum set bit.
The decreasing number of remaining bit positions bounds this loop by63
shifts and64 probes. The generic Linux __ffs branch implementation has the
same minimum-set-bit contract on nonzero words; its undefined zero case is
not used.

## Search invariant and termination in the normal bitmap domain

For 0<n<=U-64, word rounding fits unsigned long. Before each word visit:
the word base is less than n; the initial mask excludes every position below
s; all earlier candidate positions in [s,current_base) are known not to
match; and every subsequent word uses the all-ones mask.

A zero candidate preserves the absence property. Under the stated bound,
the next word base cannot wrap and strictly increases by64. If it reaches
or exceeds n, all positions in [s,n) have been excluded and n is the correct
sentinel. Otherwise the next index remains a logical bitmap word.

For a nonzero candidate, the least-bit lemma gives its first eligible bit.
The prefix invariant excludes earlier eligible bits. If the bit is below n,
it is the first match; otherwise it lies entirely in padding and no valid
match remains, so the final min returns n. Tail bits may have any values.
At most ceil(n/64)-floor(s/64) words are read in this normal domain.

The one-word inline functions in include/linux/find.h apply an explicit
tail mask for constant sizes1..64. The SMT tail lemma proves that this mask
and the out-of-line min clamp have identical results, for either the word or
its complement. Size0 is handled by the out-of-line no-load path.

## The extreme unsigned-size boundary is preserved

This source does not impose a new upper-size admission rule. It preserves
the original modulo-U operations for all u64 arguments. The ordinary
termination theorem above is deliberately qualified.

When n>U-64, a no-match scan can reach index2^58-1. Advancing it makes
((index+1)*64) wrap to0 in the C macro. That macro then tries a following word
instead of returning the sentinel. The candidate does the same. With only
the usual ceil(n/64) backing words, that is an invalid C read and a checked
HIA-view trap. A larger backing object could expose additional C behavior;
the operational correspondence still preserves the source cursor
arithmetic, but this is not a total intended-bitset theorem for that path.

The data tests explicitly observe this arithmetic continuation using a
sparse numeric word provider. They do not allocate an exabyte bitmap,
execute the invalid C access, or label that case a successful numeric search.
Other high-u64 cases that return from the final valid word are checked.

## Independent verification and actual evidence

The frozen numeric checker constructs each oracle as the explicit set of
matching bit positions. It does not parse or execute HIA. Its actual exit0
run checked 2,228,224 exhaustive16 searches, 5,960 boundary searches,
40,960 deterministic randomized searches, fourteen no-read cases, six
high-u64 returning cases, and228 independent byte decodings. Eight
deliberately wrong numeric variants were rejected.

The frozen SMT stream contains thirteen QF_BV counterexample queries and
eight concrete negative controls. A single fresh Z3 4.13.3.0 C-API context
evaluated the original entire stream, including exit, with60s/query and
600s process bounds. The actual result is thirteen UNSAT and eight SAT;
all eight full w/n/s witnesses were checked. The library and source bytes
matched before/after, API error code/callback list were0/empty, stderr was
empty, and the process exited0. This is a local C-API observation, not a
claim that a pinned CI CLI ran.

The SMT obligations cover offset decomposition, first-word masks,
complement width, eight-byte reconstruction, address arithmetic, the
least-bit induction and exit, nonwrapping cursor advance, exact found
position, interval bounds, inline tail equivalence, and empty-range result.
The unbounded word-sequence induction and exact source correspondence are
the written argument above. Neither the local numeric checks nor the SMT
queries are a formal verification of the HIA compiler or resulting object.

## Native preparation and remaining qualifications

The authored C harness preserves the complete four Linux C definitions,
two macro bodies, mask macro and generic __ffs body under explicit symbol
renaming and LP64 declarations. It plans4,152 bitmap cases and12 protected
page observations:16,620 HIA calls, each ordinary result compared with both
the original C and an independent per-bit loop. It includes unaligned
borrowed byte views, unchanged input/canaries, high unsigned offsets,
cross-word results, padding, and zero-length protected no-read calls.

The original43-file 58c compiler route is fixed, with two original120s
compiler calls and complete object/stream readback planned. No HIA compiler
call, object entry, native harness execution, linker/guest launch, kernel
activation, or new graph qualification has occurred in this source package.
Those fields stay null or false until separately observed. No old compiler,
profile, project source, ref, owner policy, or runtime entry is modified.
