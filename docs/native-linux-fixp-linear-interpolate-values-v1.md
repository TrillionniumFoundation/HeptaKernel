# Copied fixed-point linear interpolation integer value

This isolated mathematical function takes only five explicit copied
signed i32 numbers. It returns a packed validity bit 32 and original
signed-i32 result bits. Refusal is zero (a legitimate numerical zero
is represented with validity set). No angle/sine, device, controller,
network, configuration, permission, state or production path is
accessed or changed.

Exact original `fixp_linear_interpolate` from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/fixp-arith.h` is compiled as the original C fixture.
The original two ordered early equality-return conditions are kept
before any arithmetic or UB test. For reached interpolation, the
three original i32 differences must each fit i32, the original
i32 product must fit, denominator must be nonzero, MIN/-1 signed
division must be refused, and the final i32 addition must fit.
HIA computes the checks using widened i64 values (the bounded i32
product fits i64), calls the fixed original signed division
provider on the defined domain, then narrows only the checked result.
No undefined C path is evaluated for ordinary comparison.

38,813 actual HIA calls agree with independent original-step
arbitrary-precision signed math; 20,598 defined original C UBSan
calls agree (7,459 first-return, 6,528 last-return, 6,611 computed).
18,215 reached original UB rows refused, and six actual original
UBSan subprocess controls separately fail signed overflow or
unrepresentable division at subtraction, product, quotient and
final addition. Nine actual compiled semantic mutations including
accepted wrong same-ABI division provider detected; three malformed
graphs refuse without output writes. Shared provider exact object
SHA matches independent source receipt. Actual typed gate24 two
objects/eight records/one relocation; loaded native text exact.

Actual raw 2,568 and conservative 11,824 <=16,384; actual protected
16 KiB host pthread all 38,813 calls, 4 KiB verified caller reserve
and two actual guard faults. Local precise register-only signed
stack decoder additions reject memory and stack-pointer forms;
shared analyzer source unchanged. Full Linux/production deployment
remain HOLD.

```sh
python3 -B tests/linux_fixp_linear_interpolate_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
