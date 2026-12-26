# Copied fixed-point latency average arithmetic

Standalone ordinary LP64 HIA candidate for the numeric copied result
of pinned Linux `iolat_update_total_lat_avg`. No actual latency average,
time, scale cookie, timer, rate, queue, scheduler or device is read or
modified. The original C executes only on local synthetic scalar
fields and a copied sample mean.

ABI: 32 little-endian bytes, Boolean copied SSD selection and u64
window observation, old average, mean; 8-byte u64 numeric result.
Wrong shape/Boolean returns a separate adapter -22 with no write.
For SSD, original no-op bypass preserves old average even when the
window would be outside the other branch's source domain. For non-SSD,
the original typed min_t(int,4,window/250000000) first narrows the
quotient to the LP64/GCC signed-int representation. A negative
narrowed index would access outside the original factor array and is
refused before any such access; original C is never executed on this
undefined domain. Positive wrapped quotient indices, including small
wrapped indices, are retained rather than clamping the wide quotient.
The selected original five factors are exactly 2045,2039,2031,2023,2014.

Two actual ordinary PLT32 relocations call exact independent canonical
providers. Math PR #442
`native_linux_div64_u64_scalar_v1(u64,u64)->u64 effects(trap)`
commit `295ae1c1adec44decc355b1ed949c70a980ae798`, blob
`cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61`;
scheduler PR #439
`native_linux_sched_calc_load_scalar_lp64_v1(u64,u64,u64)->u64 effects(trap)`
commit `6d92065185d595c35e87fece6d43a549cfb57a5a`, blob
`61eeb00bf915d63de1e13ab0c867b53209903429`.
Source/object hashes, both imports, missing/wrong same-symbol
providers, typed mismatch and opposite link orders are verified.
No provider source is duplicated.

The original fixed-point rounding, u64 wraps and copied source
narrowing are tested against original C O0/O2/UBSan, an independent
integer model, and two cold HIA builds. Five compiled caller mutants,
undefined negative-index, shape and domain no-write refusals and both
wrong-provider SSD bypass controls are retained.

    python tests/test_linux_blk_iolatency_average_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --provider /path/to/linux_math64_div_scalar_v1.hepta --load-provider /path/to/linux_sched_calc_load_scalar_lp64_v1.hepta --build /path/to/build

This is copied scalar arithmetic, not actual latency or scheduler
integration, nor whole-Linux acceptance.
