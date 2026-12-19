# Complete pure f31 source behavior

This contract describes every unsigned pair `packed,before` for the exact 2,097-byte f31 source in `src/x86_native_stack_bounded_dispatch.hepta` (function digest `b498735c3f13f44a891156606db9bc8be05bcdb6`). It derives the result from that complete body and the fixed f38/f39 source. It is source algebra; the independent complete-function machine relation is a separate obligation.

## Input fields and the complete decision

Let n=(packed>>32)&63, d=(packed>>38)&31, s=(packed>>43)&31 and r=packed>>48. Let B=before&0xffffffff and g=before>>32. These are unsigned fields: d and s lie in 0..31, n in 0..63, and r in 0..65535.

If n=0, evaluation of the checked shift `start.upper` traps: n-1 wraps to U64_MAX before the first conditional source branch. Otherwise set i=n-1 and define:

```text
C = (B >> i == 0)
    and (B & (1 << d) == 0)
    and ((d == i) == (r == 2))
```

For nonempty B, q is the first set-bit index after d, wrapping to the least set-bit index when no higher one exists. For empty B, q=i when r=1, and q=d for every other r. This defines q for every n>0 input; it equals the actual helper/nopeer value when C and d<n hold. Then the complete return rule for n>0 is:

```text
return 0  iff C and d<n and s=q and (g<0xfffffffe or s=d)
return 65 otherwise
```

The rule includes standalone input values that the guarded upstream source chain would reject. It retains all reason values and does not assume n>=2.

## Derivation through every source block

1. The start block computes C exactly. With n>0, every shift there has a count below 64: i is 0..62, d is 0..31 and the other four counts are constants. A false C reaches invalid and returns 65.
2. At choose, n lies in 1..63. C implies B has no set bits at or above i=n-1, so it also satisfies the helper's count-bit constraint. The only remaining helper input guard is d<n. If it fails, f38 returns 65, which cannot equal the requested s in 0..31.
3. For C and d<n with B nonempty, the fixed f38 suffix selection and f39 bit-length recurrence return its first circular successor bit. The absent-current-bit conjunct means this index differs from d. The lowest-set-bit identity and the helper source relation provide its exact index.
4. With B empty, f38 returns 64. The nopeer block selects i for reason 1, otherwise d. There is no implicit restriction to three reason values in this standalone body.
5. The comparepick block checks that the actual index equals s, and that a transition has generation room or the selection stays at d. Its seventh checked shift has the constant count 32. The yes and invalid blocks return 0 and 65 respectively.

## Consequences

| Case, with the earlier guards satisfied | Additional requirement for success |
| --- | --- |
| B is nonempty | q differs from d, so g must be below 0xfffffffe. |
| B is empty and r=1 | q=i differs from d, so s=i, n<=32 and g below 0xfffffffe are required. |
| B is empty and r!=1 | s=d; the stay disjunct permits either of the two highest generation values too. |
| n=1 | Only B=0, d=s=0 and r=2 can succeed. |

The third row still requires C and d<n; it does not admit an invalid cursor merely because the final selection would stay. A helper guard failure returns 65 before the empty-result path can be taken.

The linked JSON records the exact complete source identities, every algebraic obligation, the prior source relation and the qualification boundary. No evaluator, compiler, target object or guest was invoked to derive this contract. It establishes no CAS, IRQ, concurrent scheduling, pointer authority or complete Linux behavior.
