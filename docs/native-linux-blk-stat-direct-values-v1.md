# Shared math provider in copied block statistics

The pinned Linux `blk_rq_stat_sum` calls `div_u64` on a wrapped u64
numerator and a u32 count total. The previous copied-value native HIA
candidate used an internal long-division helper. This version imports
the separately authored and qualified canonical math provider:

```text
import native_linux_div_u64_scalar_v1(u64,u32) -> (u64) effects(trap)
```

The provider is the exact source in [math PR #442](https://github.com/TrillionniumFoundation/HeptaKernel/pull/442),
commit `ef8a05240f1408792324d1036584e69fb1ed2fb1`, file
`src/linux_div_u64_scalar_v1.hepta`, blob
`b7726b81864d67696159e8697beb1f95e26a1c63`. The ordinary verifier
checks the exact source SHA-256 and independently rebuilt native ELF
SHA-256 against the qualified math receipt. No duplicate provider source
is introduced by this block branch; supply that exact file separately
when replaying before branch integration.

The caller keeps the previous 96-byte input/40-byte output copied
statistics ABI. The original increasing-count guard runs before the
provider call, ensuring the divisor is nonzero u32. In particular,
zero source count and wrapped zero total preserve the entire original
destination result without invoking division; the adapter does not
invent an error where original C returns unchanged. No undefined
zero division is called. Init/add paths also do not invoke the provider.

The ordinary compiler emits real undefined symbol and one
`R_X86_64_PLT32` relocation in the caller object, resolved by the
actual separately compiled math ELF. Both link orders compare the
original GCC O0/O2 complete-call arithmetic, independent Python,
and previous standalone native HIA. Missing and wrong symbol link
controls and a mismatched typed import compile control are required.
A same-symbol same-ABI wrong numerical provider is linked deliberately
for a numeric counterexample; all no-division paths remain unaffected.

Replay:

```sh
python tests/test_linux_blk_stat_direct_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --build /path/to/scratch --original /path/to/pinned-source-files
```

This is true shared ordinary scalar relocation, not real request
accounting, queues, per-CPU access, callbacks, locks, timing, I/O,
or production replacement.
