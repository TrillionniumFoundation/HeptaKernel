# Selected scaled decimal shared int_pow provider dependency

The previously verified historical linux_kstrtodec64_v1 source and
receipt remain intact. The new mutually exclusive ABI-compatible
ordinary scaled decimal variant uses the exact shared native
int_pow scalar provider already developed and qualified in PR #442,
commit 29d1a323c13ef8ac655569e2314e2f994eb230e1. The same repository
blob b8a97610c723f7e6e5aaf26137be15cdfa1606c3 and exact original
source path src/linux_int_pow_v1.hepta are referenced, with no
source changes, no separate math implementation, and no new
math export counted in this line. Provider source SHA-256 and
actual object SHA-256 are exactly those of the other qualification
under the same compiler; the explicit dependency manifest pins
its source-lock, ABI and validation receipt blobs as well.

The previous scaled decimal candidate's bounded text/phase/error
semantics are unchanged. On an original admitted nonzero value
with at most nineteen missing digits the selected shared native
int_pow computes the exact power of ten. A checked split 32-bit
high/cross/low product determines unsigned multiply overflow
before final result bytes are written. No timing claim is made.
Original syntax and range precedence remains unchanged, including
zero with arbitrarily large scale.

The actual four-module 26-export native image includes the two
already-existing external math-provider exports. The selected
scaled caller resolves five typed PLT32 relocations, including the
actual (u64,u32) -> u64 shared power call. Each missing provider
fails link and final repeatable image has zero relocations or
unresolved imports. The full previous 26,332 valid-domain rows and
78,996 original C comparisons reproduce exact old result streams
and original return counts. Six malformed ordinary result/capture
controls still refuse unchanged. Twenty-one actual direct external
provider boundary observations verify power-of-ten exponents 0..19
and its bounded adapter; the other PR's full qualification is not
counted again. A separately compiled wrong shared power provider
doubles instead of squares; the unchanged actual scaled caller
then yields 20 rather than original 100 for scale 2, detected by C
and independent model. All three other object identities remain
unchanged.

Replay:
```sh
python3 -B tests/linux_kstrtodec64_pow_link_native_v2.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Both selected and historic scaled variants must not be linked
simultaneously. Only ordinary numeric string values are handled;
production dispatch and full Linux remain HOLD.
