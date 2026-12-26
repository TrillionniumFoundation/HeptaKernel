# Ordinary closest-index midpoint reuse — static HOLD

This mutually exclusive candidate reuses the exact adjacent-pair sum
and signedness already computed and validated before the midpoint
decision instead of decoding mode and adding those same operands again.
The original adjacent order and signed-range checks and complete
validating tail are retained at their original time. The choice,
distance handling, including ILP32 signed/unsigned distinction, and
tail are byte-identical to the prior source. No validation is elided
on any ordinary supplied numeric array.

The exact two cold native objects are identical. Both the new candidate
and pinned old V4 are refused by the already approved unchanged strict
decoder for five `setge` instructions each. No whitelist changes or
alternate decoder were attempted. The strict raw stack bound is not
computed and neither candidate was invoked. Earlier V4 value and cost
results are historical and not a new strict acceptance. No new original
C comparisons, actual guard, or benchmark were run.

The first authoring build was rejected before any native object was
emitted because of nonunique local names; names were corrected before
the two cold builds. The replay only materializes the pinned sources
and checks the static refusal, not their user-space numerical exports.

No actual scheduler, kernel state, permissions, resources, device or
network use. The candidate remains HOLD and unselected.
