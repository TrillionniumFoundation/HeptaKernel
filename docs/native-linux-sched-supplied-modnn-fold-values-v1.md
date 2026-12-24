# Supplied integer Mersenne remainder fold

This is a standalone ordinary numerical candidate for original
`rs_modnn` in the pinned `include/linux/rslib.h`. It uses only
three supplied integers; no actual codec, object pointer, ECC/
transport operation, device or kernel state is created or accessed.
The original header and source specifying the two integer parameter
fields are locked. The C reference extracts the exact original
function body and projects only its two copied integer fields into a
local ordinary test record; no original codec initialization or other
function is included.

ABI `native_linux_sched_supplied_modnn_fold_values_v1(i64,u64,u64)
-> i64 effects(trap)`. Inputs x as sign-extended i32, mm in 1..30,
nn exactly (2^mm)-1. Negative x returns unchanged as in the original.
Nonnegative x follows the original folding loop. The adapter
refuses invalid profile/width with INT64_MIN (outside the original
i32 result range). The original header's documented symbol width
range 1..15 is distinguished from the separate mathematical
extension of explicit supplied parameters 16..30. This is not
a claim that an actual codec accepts or supports that extension.

## Mathematical correctness

Let B=2^mm, n=B-1. At any loop with x>=n write y=x-n=qB+r,
0<=r<B. The original next value is q+r. Since B≡1 modulo n,
it is congruent to x modulo n. It is nonnegative and less than x.
More strongly, x-2(q+r)=q(B-2)+(B-1-r)>=0, so each iteration
at most halves the nonnegative integer. For x<=INT32_MAX,
at most 31 iterations are needed, attained for mm=1, x=INT32_MAX.
No intermediate signed overflow occurs in this domain because the
folded value is at most the prior nonnegative input. When the loop
terminates the result is in [0,n) and congruent to the original x,
so equals the mathematical remainder of that nonnegative input.
For negative x the loop is not entered and negative identity is
preserved (no claim about canonical negative modulo). The proof
does not concern invalid supplied mm/nn or actual codec state.

## Actual ordinary numerical evidence

Actual LP64 ELF64 and true i386 ELF32 QEMU original C O2/UB trap
execute 1,997,277 numerical rows per profile (every x in
0..65535, mm=1..30 plus directed signed edges and deterministic
integer sequence). O0 on each word profile runs 154,077 rows.
Zero differences from independent integer remainder/identity;
both use 32-bit original int type. On the complete O0 corpus,
154,077 actual original host C/independent fold and both cold
x86-64 native HIA images agree, including 15,407 negative identities
and 77,037 explicit mathematical mm>15 extension rows. The 31-step
bound is verified by the mathematical model, not runtime instrumentation.
Eight adapter refusals and two actually compiled mutant controls
preserve profile and fold behavior.

No physical i386 HIA, actual codec/transport integration or production
route is qualified. No original kernel source is replaced.

```
python3 -B tests/test_linux_sched_supplied_modnn_fold_values_v1_native.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --original PINNED_WHOLE_SOURCE_DIR --build NEW_BUILD
```
