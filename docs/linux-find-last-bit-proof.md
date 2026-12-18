# Linux last-set-bit source proof

Status: SOURCE_ONLY. The HIA candidate and C fixture have not been compiled or invoked. This document proves the stated source relation under the borrowed-view preconditions; it is not a compiler proof or a native result.

## Frozen operation and names

Linux `lib/find_bit.c` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` defines `unsigned long _find_last_bit(const unsigned long *addr, unsigned long size)` and exports `_find_last_bit`. The same commit's `include/linux/find.h` declares that provider and supplies the public inline `find_last_bit`. The candidate exports both actual names. It implements the generic LP64 operation, with 64-bit unsigned long, eight-bit bytes and little-endian word storage.

The HIA machine interface is the established `readbuf,u64 -> u64`: pointer, byte length and size occupy RDI, RSI and RDX; RAX carries the result. It is not the Linux two-word pointer/size C ABI. No existing provider, public/packed adapter, PMM, scheduler or boot source is modified.

A same-name C prototype in the guarded fixture deliberately declares all three machine words. The fixture must be linked only to the new admitted HIA object, not to a Linux C definition using the two-word ABI.

## Preconditions and exact result

Let n be any u64 value. For n>0, define W=floor(n/64)+(n mod64 !=0), without evaluating n+63, and require one stable readable view of at least 8W bytes. Its byte order represents W little-endian 64-bit words. The upper padding bits of the final word are arbitrary.

For n=0 no readable bytes are required. The candidate returns0 before any load; the public wrapper only calls that provider. A null or protected pointer with zero extent is consequently unused.

For a valid stable view, the result is the greatest i<n for which bit i is set, or n if that set is empty. No atomicity, concurrent snapshot, pointer validity outside the view, or bounded wall-time claim is inferred. If an actually fetched byte is outside the borrowed extent, the original HIA buffer.load trap rules apply; the theorem does not turn such malformed calls into ordinary not-found results.

## Word reader and access bounds

The existing provider's `linux_find_read_word` is private: it is absent from the export table and has no public borrowed-view ABI. Importing it would invent an interface. The new source copies that complete function with only its name changed to `linux_last_read_word`; all instructions, values, effects, block arguments and terminators remain byte-identical. The full before/after text and inverse are in source-relation.json.

For each visit it reads the eight bytes at offsets8j through8j+7. The original loop shifts byte k by8k for k=0..7 and ORs the results, exactly reconstructing the little-endian word. Those shifts are0..56 and the loop ends at8. Unaligned views therefore have the same value under the stable-byte assumption.

For n>0, the initial j=floor((n-1)/64) satisfies 0<=j<=2^58-1. Every later j is smaller. Thus8j<=2^61-8, its last byte is at most2^61-1, and converting that offset to the LP64 usize loses nothing. The complete required extent8W is at most2^61. No byte-offset addition wraps. These are arithmetic bounds, not assertions that such enormous allocations exist on a particular host.

## Highest-word mask

Write n=64q+r with0<=r<=63. Unsigned subtraction computes (0-n) modulo2^64. Since64 divides2^64, masking that subtraction with63 gives0 when r=0 and64-r otherwise. Therefore:

- r=0: the shift is0 and the mask is all64 bits.
- 1<=r<=63: UINT64_MAX>>(64-r) has exactly its low r bits set.

The shift can never be64. This is exactly the pinned `BITMAP_LAST_WORD_MASK(n)` definition. The mask is applied only on the initial highest word. Every earlier word is entirely below n and uses UINT64_MAX. Padding bits cannot create a candidate, including the poisoned high-bit cases in the fixture.

## Nonzero highest-bit helper

The word loop calls `linux_last_high_bit` only after its masked candidate is nonzero. This preserves the explicit nonzero precondition of both pinned x86 `__fls` and generic `generic___fls`.

Let v be the initial nonzero candidate. At helper index k, the probe word is floor(v/2^k), still nonzero. If shifting it right once yields0, the probe word is1, hence k=floor(log2(v)) and is the highest set-bit index. Otherwise the shifted word remains nonzero, k increases by1, and the invariant persists. As v<2^64, termination occurs with0<=k<=63 after at most64 probes. Every shift is by the constant1; the index does not overflow.

This loop is a source-level implementation of the `__fls` result. It makes no instruction equivalence, BSR use or timing claim.

## Reverse-scan invariant and termination

At the initial word j, every word above j is outside the logical bitmap. At every later word, all previously visited larger word indices have had zero eligible bits. The mask includes precisely the eligible bits of the current word.

If the masked word is nonzero, its highest bit k is at least as large as every other eligible bit in that word; every larger word has already been excluded. Therefore64j+k is the greatest set-bit position below n. For the initial partial word the mask also gives k<r; for all earlier words every k<=63 lies below n. The final multiply-by64 and addition stay at most n-1 and do not wrap, even at n=UINT64_MAX.

If the masked word is zero and j>0, decrementing j preserves the invariant and uses an all-ones mask. The natural-number rank j strictly decreases. If j=0 is also empty, all eligible bits are absent and the candidate returns n.

Linux writes this last test as `while (idx--)`. At idx=0 the C unsigned post-decrement updates a local variable to UINT64_MAX, but the condition was0 and no later statement reads that local. The HIA tests zero before decrement. It preserves all subsequent observable behavior, results and visited word indices while never constructing an underflowed live cursor.

The earlier forward scanner's separately documented wrap limitation is not silently removed. This new reverse operation has its own proof for all u64 sizes with valid backing because it never tests a wrapped next-word base.

## Public inline relation

For runtime sizes the pinned public inline calls `_find_last_bit`. For a constant size1..64, `small_const_nbits` permits the one-word path and excludes0. Its GENMASK(n-1,0) selects exactly the same low n bits; its guarded `__fls` returns the same result. At size64 that mask is all bits. The new public HIA wrapper always calls the local provider, so it preserves the result on both branches without claiming the same optimization or atomic word-load behavior.

## Finite guarded fixture and its limits

The fixture has153 authored rows:27 baseline cases and two cases for each final-word width1..63. Each tail pair checks padding-only poison and the last valid bit together with all higher padding bits. Baselines include empty, absent, full64-bit, high-bit63, whole-word gaps, four-word scans and a fifth-word boundary.

Each row is presented to both exports at three positions in a protected three-page mapping: middle-page start, middle-page end and middle-page offset1. The middle page is read-only during every call and compared in full afterward. The start/end positions expose lower/upper boundary violations respectively; the unaligned position exercises byte-based loading. This does not claim every illegal read in every placement is separately observable.

An independent ascending individual-bit oracle checks the authored expected integer before either HIA call. It neither reverses words nor uses `__fls`. Two additional zero-size pointer controls, PROT_NONE and NULL, call both exports with extent0. The fixed total is153*3*2+4=922 HIA entries per future execution, or1844 for distinct O0/O2 harness executions.

Only an inert scan of the literal data has checked those finite expected values at source-preparation time. No HIA evaluator, C fixture, compiler, native process or solver was invoked. The fixture covers a finite subset up to257 bits and cannot establish the full-u64 theorem, compiler correctness, runtime stack bounds or kernel activation.

## Future admission

The future plan pins original views compiler58c and original frame/object helper9db. The new source alone is to be compiled twice under the original120-second compiler limit, with complete original stdin/stdout/stderr and object-byte equality. The object must independently match the exact two-export672-byte metadata, no imports/undefined symbols/external relocations, and all original ELF gates before either C harness execution.

Any C toolchain and runtime environment must be measured and frozen at that later step. The planned process memory and physical-input/output limits remain2GiB and128MiB, with64MiB per file. Actual object, compiler observations, native results, process/tool identities and source peer remain null in this package. The unchanged older provider and its native evidence are provenance, not results for this candidate.
