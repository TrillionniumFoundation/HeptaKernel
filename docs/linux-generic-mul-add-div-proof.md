# Generic Linux 64-bit multiply, add, and divide

Status: source reasoning and authored arithmetic data checks only. No HIA compiler, GCC, native image, kernel, or guest has executed this candidate.

## Contract and fixed source

The export `native_linux_generic_mul_u64_add_u64_div_u64` has four unsigned 64-bit arguments and an unsigned 64-bit result. Write B = 2^32, Q = B^2 = 2^64, and M = Q - 1. The admitted domain is 0 <= a,b,c <= M and 1 <= d <= M. Its result is min(floor((a*b+c)/d), M).

The generic C body is pinned to Linux7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, lib/math/div64.c, blob0b10ded09a9bc1a571e4c699c788c06d3f88000d. The original function saturates an unrepresentable unsigned quotient. The x86-64 asm override in arch/x86/include/asm/div64.h uses divq, which may raise #DE on quotient overflow. This export is explicitly generic and does not claim that overflow path is equivalent to the architecture override. Divisor zero is outside the contract and is never passed by the fixture. No supplemental trap ABI is claimed.

The C reference retains four complete upstream function definitions: div64_u64, add_u64_u32, the unsigned-128 multiplication helper, and the generic multiply-add-divide body. Surrounding host typedefs, fixed BITS_PER_ITER=32, branch annotation, compiler barrier, and name macro are explicit adapters. The source relation records whole definitions and exact positions. The independent reference uses unsigned __int128 to form and divide the numerator directly.

## Exact multiplication from 32-bit limbs

Write a=a1*B+a0 and b=b1*B+b0, with all limbs in [0,B-1]. The HIA source computes:

- w0 = a0*b0.
- t = a1*b0 + floor(w0/B).
- w1 = (t mod B) + a0*b1.
- h = a1*b1 + floor(t/B) + floor(w1/B).
- l = ((w1*B) mod Q) OR (w0 mod B).

Expanding these equations gives a*b=h*Q+l and 0<=l<Q. The OR combines disjoint fields: its lower operand is less than B and its other operand has its low32 bits zero.

Every multiplication of two limbs is below Q. In particular floor(w0/B)<=B-2, so t <= (B-1)^2+(B-2)=Q-B-1 < Q. Also w1 <= (B-1)+(B-1)^2=Q-B < Q. The high term h equals floor(a*b/Q), which is at most Q-2 because M*M=Q^2-2Q+1. Its nonnegative intermediate partial sum cannot exceed final h. Wrapping multiplication/addition in these bounded expressions therefore agrees with mathematical arithmetic. The intentional truncation is w1*B modulo Q in the low word.

## Adding the third operand

The source computes L=(l+c) mod Q. It sets carry iff L<l. Since 0<=l,c<Q, l+c<2Q and this unsigned comparison is exactly the carry out of bit63. Then H=h+carry, so a*b+c=H*Q+L.

The maximum numerator is M*M+M=Q^2-Q, strictly below Q^2. Thus H<=M and adding carry to h cannot overflow the high word. Both the C unsigned __int128 oracle and original generic unsigned-128 helper compute the numerator without 128-bit wrap.

The authored vectors exercise 11421 add-carry cases; the argument above covers the whole admitted domain.

## Saturation and the single-word path

For d>=1, H>=d iff H*Q+L>=d*Q iff floor((H*Q+L)/d)>=Q. Exactly this predicate requires saturation to M. It includes H=d, not only H>d.

When H<d the quotient fits in64 bits. If H=0, the source directly computes L/d using checked unsigned division. Its divisor is nonzero on the admitted domain, and this path has no loop.

The fixture distinguishes a legitimate result M from saturation. Both return the same value, but their numerator/divisor relationship differs. For example (M,1,0,1) is a fitting quotient M and (M,1,1,1) saturates. The data classify saturation by H>=d, never by result==M.

## The 64-step quotient and remainder invariant

For 0<H<d, let H0=H and L0=L. Initially q0=0 and r0=H0. After i high-to-low bits of L0 have been consumed, define P_i=H0*2^i+floor(L0/2^(64-i)), for 0<=i<=64. The invariant is:

P_i=q_i*d+r_i, 0<=r_i<d, and 0<=q_i<2^i.

It holds at i=0 because H0<d. The next bit x is0 or1. Let T=2*r_i+x. Since r_i<d, 0<=T<2d. Exactly one subtraction suffices if T>=d; otherwise none is needed.

The low64 bits u=T mod Q do not suffice when T crosses bit64. The source retains carry=r_i>>63 before doubling. For x in {0,1}, carry is1 exactly when T>=Q.

- With carry1, Q<=T<2d. Since d<Q, subtraction is required. Unsigned (u-d) mod Q equals T-d, and 0<=T-d<d<Q, so the result is exact.
- With carry0, T=u<Q. Testing u>=d decides whether to subtract. Either branch leaves the remainder in [0,d).

The quotient is doubled and the subtraction decision appended as its next bit. This preserves P_(i+1)=q_(i+1)*d+r_(i+1). Since P_i<d*2^i, q_i<2^i; through i=64 it never exceeds M. Wrapping quotient arithmetic therefore loses no live quotient bits.

The counter starts at64 and decrements only when positive. This path executes exactly64 rounds. At i=64, P_64=H0*Q+L0=a*b+c, so q_64 is the desired quotient and r_64 its exact remainder. The public ABI returns only the quotient.

The authored data run checked 1093952 iterations against the unbounded-integer prefix equation, including 257295 carry1 steps. This is a finite mathematical model check, not execution of HIA or a formal solver proof.

## Widths, effects, and source checks

All arithmetic values and shift counts are u64. Right shifts are by32 or63, below64. Left movement uses explicit modulo-Q doubling or multiplication, avoiding assumptions about checked left-shift value overflow. The only divide is on the single-word path with d>=1. No memory operations, borrowed arguments, imports, or calls occur. Declared trap effect8 covers checked operations; none must trap on an admitted input.

The source has one function,12 blocks,52 typed operations,91 unique typed declarations,15 branch/jump edges, and three return blocks. An authored text check verifies block reachability, local use-before-definition, edge arity/types, and unique names. Its initial comparison allowlist omitted compare.lt and rejected its own audit; the corrected audit preserves this observation and changes no candidate bytes.

## Frozen finite cases and future qualification

Six ordered groups contain 4096, 9000, 30543, 159, 4096, 56 cases, total47950: dense small values; boundary Cartesian values;32-bit limb crossings and H/d adjacency; near-M quotients; deterministic random inputs; and floor/roundup forms of all28 original Linux test rows. Every divisor is nonzero.

Expected complete native stdout has 4688242 bytes, SHA256 d7fd65d7f0a2ca91ec02eafba993e2856e5d52188d5638093758d5a8fade259a, fingerprint 22376f5678c982aa. It is generated expected data, not an observed native result. C will compare each HIA result against the complete generic Linux body and an independent unsigned __int128 oracle, then check totals/fingerprint. Eight wrong arithmetic-result controls are distinguished by the generated data; mutated HIA/C is never executed.

Future qualification must use the unchanged compiler, read whole object/352-byte metadata and streams, and verify all linked HIA text/metadata as well as numeric results. Object, native, kernel and guest qualification are all pending.
