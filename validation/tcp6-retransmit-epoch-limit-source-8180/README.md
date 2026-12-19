# TCP6 retransmit minimum epoch limit — source component

This component calculates the smallest rolling-clock lifetime limit that leaves the retransmission deadline observable as an active epoch. The full private `rt_epochs` body is copied byte-for-byte from `net_tcp6_retransmit_epoch_formula.hepta.in`.

## Contract

`native_tcp6_retransmit_minimum_epoch_limit(origin, rto_seconds)` returns `origin + T + 1` when that value is at most `18446744073709551598`. Otherwise it returns `UINT64_MAX`. Here `T` is the unchanged provider's required epoch count. Every input outside the exact singleton set 1, 2, 4, 8, 16, 32 is normalized to 60 seconds, as in that provider.

The extra epoch is necessary: the rolling clock publishes terminal epoch `L` after stopping, while its active reader requires phase 2. An origin of zero consequently needs limits 23, 43, 83, 164, 326, 650 or 1216 for the seven timeout classes. The two 32/60-second limits exceed the former 512-epoch lifetime bound.

The returned limit is a prospective initialization bound. This helper does not change the lifetime of an already active clock. A caller must still establish the clock generation, read budget and scheduling/device premises.

## Source review

The source has two functions, four blocks, 43 operations, two branch edges and one private call. Full function-global definition uniqueness, local uses and types, both branch argument lists and all return types were inspected. The 1,388-byte private helper is identical at original offset 27139 and new offset 945. The derivation includes the complete integer-domain argument and 35 exact boundary examples.

An unpublished draft used the same `one` definition name in two blocks. Its identity and the source correction are retained in the derivation; the final source uses `limit_one` in the success block. Neither draft nor final source has been interpreted or compiled.

No existing TCP entry, clock initializer, production caller or catalog qualification is changed by this commit. Independent source review, compiler/profile acceptance, native behavior and integration remain open.
