# Proof-equivalent supplied integer remainder, real typed provider link

The previously qualified ordinary Mersenne fold preserves negative
identity, validates x as signed i32 with explicit 1..30 mm and exact
nn=(2^mm)-1, and proves the nonnegative result equals x mod nn.
The new isolated numerical candidate uses that theorem: preserve
negative or already-reduced x immediately; otherwise invoke the
existing canonical ordinary remainder provider, with a nonzero u32
divisor guaranteed by unchanged validation.

The new entry `native_linux_sched_supplied_modnn_remainder_link_v2`
has the same scalar ABI/refusal as the original fold candidate.
It imports the exact fixed PR #442
`native_linux_div_u64_remainder_scalar_v1(u64,u32)->u32 effects(trap)`,
source and object identity locked. No provider implementation is
duplicated into this tree. The caller contains one actual PLT32
relocation to that symbol, and two independent cold compiles/links
and reverse link order agree on numerical outputs. Missing provider
link fails, a genuinely compiled same-name wrong-remainder provider
changes a directed value, and a caller argument signed-width mismatch
refuses compilation. These are ordinary link correctness controls,
not security or actual kernel/runtime or codec integration.

The previous fold object is rebuilt at its exact historical hash.
The complete 154,077 prior O0-domain corpus is compared against both
implementations and fresh original C LP64/true i386 ELF32 under
O0/O2/UB trap, with independent mathematical fold/remainder model.
All agree on the original numerical result. On this corpus the
input classifications imply 56,181 remainder-branch rows,
82,489 already-reduced and 15,407 negative identity rows; this is
a derived branch partition, not an instrumented dynamic call count.
All eight prior adapter refusals agree. The previous direct fold
source remains unchanged.

This establishes an isolated proof-equivalent alternate arithmetic
route, not a measured speedup, actual RS/ECC codec, transport,
device, pointer or kernel operation. Physical i386 HIA and any
production/default route remain HOLD.

```
python3 -B tests/test_linux_sched_supplied_modnn_remainder_link_v2_native.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --original PINNED_WHOLE_SOURCE_DIR --provider-root PINNED_PROVIDER_DIR \
 --build NEW_BUILD
```
