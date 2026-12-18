# Independent review: generic unsigned multiply/add/divide

Decision: PASS for the frozen source and finite expected-data package. No blocking source or fixture defect was found. This review executes no HIA compiler, C compiler, candidate HIA/C, native image, kernel, or guest. It supplies no machine-code qualification.

## Fixed inputs and scope

The source package is READY bf316ab353b49ee1f73d93245c7fdd6e4f020e5d, published by ROOT at cca9e7a5a005d7d2d9f05d59b0f037daf3250d51.

- HIA: 40d056270374ff1eadb3d8c08ffea7101d7bfa60, 4,303 bytes.
- C fixture: 92974da88dc3ba705fca7c8ca18f7878a1134cce, 9,354 bytes.
- Reference: 56eb137e73e527d1a86746834560b1cbbdab1f71, 3,747 bytes.
- ABI: 3004e221ba8375e4b6104452022a0853a1685ba7.
- Proof: ed73aa8ff155987f56e912b6f27d61f3e18d0b52.
- Source relation: 8e02b81eb40553ea964d3b5caa3dbcd5712aa472.
- Fixture plan: b164318a7b2219d3b1b56325966665308e2f9fab.
- Complete expected stdout: bfc54725bac6e22f0da737815fad5b96eee76b1c.

All candidate HIA, C fixture, reference, ABI, proof, relation, arithmetic generator, and source-text checker were read as complete text. The author arithmetic generator and source-text checker were not executed by this reviewer. Complete upstream files were independently fetched from gregkh/linux at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d and compared byte-for-byte with the frozen inputs:

| Upstream path | Git blob | Bytes |
| --- | --- | ---: |
| lib/math/div64.c | 0b10ded09a9bc1a571e4c699c788c06d3f88000d | 8,383 |
| include/linux/math64.h | 99189410d4bb73dd8ecaf63f998b87ca47d31506 | 11,555 |
| arch/x86/include/asm/div64.h | 8a2d343f977ec788f29104b1fa76c7f3b7576e47 | 3,113 |
| lib/math/test_mul_u64_u64_div_u64.c | d12dc05938fb53202aeff6114c67e09a1dca8757 | 6,846 |

The four whole definitions in the reference, of 87, 63, 184 and 2,363 bytes, match the originals at their recorded offsets. Concatenating every declared reference segment reproduces the whole header. The complete 28-row original table is retained in the fixture.

This review does not re-establish filesystem custody or any earlier tool execution. The current VM is offline. Git and functions.exec supplied immutable source texts and the pure arithmetic review.

## Whole-domain source reasoning

Let Q=2^64, B=2^32 and M=Q-1. The explicit domain is 0<=a,b,c<=M and 1<=d<=M. The export returns min(floor((a*b+c)/d),M).

For a=a1*B+a0 and b=b1*B+b0, each limb is below B. The source forms w0=a0*b0, t=a1*b0+floor(w0/B), and w1=(t mod B)+a0*b1. The upper and lower product words are h=a1*b1+floor(t/B)+floor(w1/B), and l=((w1*B) mod Q) OR (w0 mod B).

Expansion gives a*b=h*Q+l. The lower-word OR combines disjoint bit fields. The important intermediate limits are t<=Q-B-1 and w1<=Q-B, both below Q. The final product high word is at most Q-2; its nonnegative partial sum cannot exceed that bound. Thus no needed carry is discarded by the wrapping arithmetic. The only intended product truncation is the low-word multiplication by B.

The addend is incorporated before classification. With L=(l+c) mod Q, the unsigned predicate L<l is exactly the single addition carry. H=h+carry cannot overflow: the largest complete numerator is M*M+M=Q^2-Q. Therefore N=a*b+c=H*Q+L is exact in 128 bits.

For positive d, floor(N/d)>=Q holds exactly when H>=d. The equality case must saturate, and the code includes it. If H=0 and H<d, L/d is an ordinary valid unsigned division. Divisor zero is excluded by both ABI and fixture. The HIA happens to return M at d=0; this review makes no result or exception equivalence claim there.

For 0<H<d, the division state starts with quotient 0, remainder H and 64 input bits. After k bits, the mathematical prefix is P_k=N >> (64-k). The required invariant is P_k=q_k*d+r_k, 0<=r_k<d and q_k<2^k. Advancing one bit forms T=2*r_k+bit<2*d, so at most one subtraction is required.

The source captures r_k>>63 before wrapping the doubled remainder. If this carry is 1, T>=Q>d. Wrapped subtraction of d from the low word gives exactly T-d, which is below d and Q. With carry 0, the ordinary unsigned comparison against d is sufficient. This establishes the crucial 65th-bit behavior. Appending the subtraction decision to the quotient preserves the prefix equation and cannot discard a live quotient bit. The counter is decremented only after the zero test, and the long path takes exactly 64 rounds.

Every checked right shift uses 32 or 63. The checked division is reached only with a positive divisor on the admitted domain. The 12 blocks, 52 typed operations, argument forwarding, branch conditions and three returns were reviewed. There are no external calls, memory operations, borrowed views or aliasing preconditions. The single scalar export is [u64,u64,u64,u64] -> u64, effect mask 8. This is a manual whole-domain argument, not a solver-generated proof of the compiler.

## Reference and fixture boundaries

The reference fixes LP64 and BITS_PER_ITER=32. Its complete generic Linux division body is preserved; host typedefs, name alias, branch annotation, optimizer barrier and helper selection are explicit adapters. The unsigned-128 helper and independent C oracle cast before multiplication. Their maximum numerator is below 2^128, so neither needs a 129th bit.

The complete x86 source expressly documents divq overflow exceptions. Generic saturation is the only equivalence target. This export is not an overflow-path substitute for the x86 assembly override.

The fixture checks divisor positivity before invoking any of its three arithmetic functions. All shift counts, boundary additions, conditional H-1/H+1 divisors and table round-up additions are defined in the admitted domain. Its xorshift operations and fingerprint multiplications use unsigned 64-bit wrapping. PRIu64/PRIx64 match uint64_t arguments; no signed overflow or unguarded division by zero was found. A failed comparison exits with an explicit diagnostic before recording the case.

## Independent finite calculation

The reviewer method is 2b041f54384fdfcc1eb719c8c34ed5834fdeb76d, 12,430 bytes. Its original result is d0ea1cfa9452d8fbca11c454dcb7747d45779ecb, 4,033 bytes. One actual pure-JavaScript invocation completed successfully in 5,297 ms.

It reads the C fixture's frozen arrays and seed, reconstructs the ordered input sequence, and computes each answer with unbounded BigInt multiplication, addition, division and remainder. It never invokes the author's limb or shift/subtract model. For carry coverage, every numerator prefix is independently divided; its remainder before a step determines the retained top bit.

| Group | Independent count |
| --- | ---: |
| Small a,b,c and positive d | 4,096 |
| Boundary Cartesian inputs | 9,000 |
| Limb and high-word/divisor adjacency | 30,543 |
| Quotients near M | 159 |
| Deterministic random inputs | 4,096 |
| Original Linux floor and roundup rows | 56 |
| Total | 47,950 |

The adjacency group has 6,480 limb/addend tuples. Its two unconditional divisors contribute 12,960 cases; positive H contributes 5,695, H>1 contributes 5,409, and H<M contributes 6,479, totaling 30,543. The near-M group is 3*(9*5+8)=159.

The method compares every reconstructed line, then the entire reconstructed output including the final summary. All 4,688,242 bytes match bfc54725bac6e22f0da737815fad5b96eee76b1c, SHA256 d7fd65d7f0a2ca91ec02eafba993e2856e5d52188d5638093758d5a8fade259a. The fingerprint is 22376f5678c982aa and final PRNG state is 2e9ad4c441c0b0f2.

Independent classifications agree: 21,011 saturated, 17,093 long-division and 9,846 direct cases; 11,421 addition carries; 2,307 fitting quotients equal to M. The last count is kept separate from saturation. All 1,093,952 independent prefix checks agree, including 257,295 retained remainder carries and 634,289 subtractions. All eight authored wrong-result controls differ from the exact mathematical answer.

All 352 expected metadata bytes were reconstructed independently: HIALVW01, one 320-byte record, 44-byte export name, four u64 inputs, one u64 result, effect 8, symbol index 2, no calls and contract 1. Resulting raw metadata is 9df426418b970040d3244c9728de418290c71827.

These are expected-data results. The embedded expected summary text NATIVE_NUMERIC_PASS is not an observed native receipt.

## Remaining execution requirements and preserved history

No source correction is required before the separately reviewed compile request. Actual compiler acceptance, object bytes, machine ABI, linked text/metadata, process outcome and native numerical behavior remain pending.

The complete expected native stdout is about 4.47 MiB, within an 8 MiB per-file cap. A future observer must retain the complete stream, compare all bytes, and parse only the final JSON summary line. Applying json.loads to the entire CASE-line stream would fail. Any total disk budget must also account for retained streams, serialized reports and archives. No execution method was reviewed or approved by this source review.

The original authored source-check failure ab776396f763dc9f131b148026753b6e124d2def remains preserved. It arose from the checker's missing compare.lt allowlist entry and did not alter the HIA. The reviewer runtime was replaced before its first method construction completed; the independent data invocation described above was the first one that actually ran after immutable input recovery. No candidate was replayed.

The existing int_pow source a8eeb1594398c38d56df8b5bdb9f70d628c7002a was independently read earlier and remains unchanged. Its existing implementation is not duplicated by this component. Historical native claims belong to their original evidence and are not enlarged here.

ROOT remains the only ref writer. This reviewer created only immutable review blobs.
