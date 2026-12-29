# Hybrid supplied integer fold / linked remainder

The previous proof-equivalent direct remainder route had mixed
near-boundary performance. The new ordinary scalar candidate preserves
the same guard, inputs, signed identity and refusal as V1/V2.
For already-reduced nonnegative x, return x. Modulus one always gives
zero for nonnegative x. Otherwise execute exactly one original fold;
if the result is already below nn return it, and only for a still
unreduced value invoke the exact existing canonical typed remainder
provider. The earlier congruence proof guarantees both paths agree
with the original complete folding loop.

New entry `native_linux_sched_supplied_modnn_hybrid_link_v3` shares
the previously pinned PR #442 remainder source/object via one real
typed PLT32 relocation. Prior V1 fold and V2 direct remainder source
and object identities are preserved without modification, both
rebuilt and compared. No external provider source is copied into
this branch.

All 154,077 identical established O0-domain cases match original
LP64/true i386 ELF32 C O0/O2/UB trap and both earlier native objects,
both cold new native images and reverse link semantics. The original
profile output and full numerical transcript are byte-identical to
the previous direct remainder test. Derived input partition:
82,489 nonnegative already-reduced, 15,407 negative identity,
4,596 modulus-one, 25,961 resolved after one fold, 25,624 requiring
the canonical remainder. Thus on that corpus the mathematical
remainder-branch count is down from 56,181 to 25,624. These counts
are not dynamically instrumented calls or actual elapsed performance.

Eight adapter guards, actual missing-provider refusal, genuine
wrong-same-name provider and typed argument mismatch controls pass.
The wrong provider affects the directed true remainder case but
leaves the directed negative, modulus-one and one-fold terminal
paths unchanged, checking the bypass partition without changing
provider ABI. No new actual codec/ECC/transport or system state is
touched. The three ordinary candidate versions remain available,
and neither production nor default routing changes.

```
python3 -B tests/test_linux_sched_supplied_modnn_hybrid_link_v3_native.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --original PINNED_WHOLE_SOURCE_DIR --provider-root PINNED_PROVIDER_DIR \
 --build NEW_BUILD
```
