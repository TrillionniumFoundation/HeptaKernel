# Exact reciprocal division candidate for immutable watermark boost

This independent provider keeps the same two scalar ABIs and the original
Linux source/fixture contract. It reimplements only division by 10000,
with a separate compact typed caller. The v1 provider and caller remain
unchanged. This is not a production provider selection.

Let B=2^32, N=B^2=2^64, D=10000 and m=floor(N/D).
Here m=1844674407370955=429496 B+3133608139. For any unsigned word
0<=x<N,

    0 <= x/D - x*m/N < x/N < 1     (when x>0).

Thus h=floor(x*m/N) is the exact quotient or one less. Since h<=x/D,
h*D<=x; the unsigned subtraction x-h*D cannot underflow and is strictly
less than 2D. Adding one if the remainder is at least D returns the
exact quotient, and the corrected quotient is in [0,floor((N-1)/D)].

Write x=aB+b and m=cB+d with a,b,c,d<B. Calculate

    p0=b*d
    t=a*d+floor(p0/B)
    u=b*c+(t mod B)
    h=a*c+floor(t/B)+floor(u/B).

The identity follows by collecting powers of B in x*m. Each 32x32
product is below B^2; t<=B*d-1<B^2 for d>0;
u<=(B-1)(c+1)<B^2 since c<B. The final positive partial sums are
bounded by h<N. These operations therefore preserve their exact values
under the HIA u64 wrap instruction semantics, with a final single
correction. No native division, floating point approximation, or
widened machine register is assumed.

Reproduce the direct isolated old/new division helper comparison and the
complete original Linux scalar/typed regression:
```sh
python3 tests/linux_watermark_boost_division_v2_compare.py \
  --compiler-dir "$QUALIFIED_DISJOINT_DIR" --output "$NEW_DIRECT_OUTPUT"
python3 -I -S -B tests/linux_watermark_boost_reciprocal_v2_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-watermark-boost-reciprocal-v2.json)
retains 100,035 direct native calls per arm, including 8,083 correction
cases, with exact Python quotient agreement. The latest six AB/BA
same-input direct-host medians are 188.08ms long division and 60.75ms
reciprocal; separate first-run 164.36ms and 51.10ms. Host samples include
the same Python/ctypes caller; this is not a kernel workload speedup.
Both original scalar/typed corpus digests are unchanged. All 67,340
scalar and 168,352 typed calls, source-locked C/model, protections,
negative controls and actual protected scalar pthread replay passed.

Scalar conservative stack bounds are 12,208 and 12,352 bytes; linked
typed consumer is 17,728 bytes (raw 4536), still over the unchanged
16KiB bound. The typed path remains **HOLD** for deployment.
Only a pure immutable proposal is calculated. No live zone/flags,
wakeup, reclaim, page state, interrupt caller or default path is changed.
