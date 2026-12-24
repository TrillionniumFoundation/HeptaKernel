# Copied sign-extension values

Two scalar entries operate on an explicit copied integer and the
zero-based sign bit index. Mode 0 returns domain validity, mode 1
returns the sign-extended signed result as a normalized unsigned
64-bit bit pattern. Other modes or index outside the documented
0..31 / 0..63 domain return zero; zero is a legitimate result so
callers must check mode-0 validity. No actual pointer, register,
bitmap, device, configuration, or system state is accessed or
modified. No production path changes.

The original two functions in Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/bitops.h` are byte-locked. Original C left shifts
the unsigned narrow value, casts to signed and then shifts right;
the actual two GCC O0/O2 UBSan C profiles implement the expected
arithmetic right shift. HIA instead explicitly constructs the lower
bit mask and fills upper bits only if the selected sign bit is set,
and the independent model reduces modulo 2^(index+1) then subtracts
that modulus for a negative signed result. No assertion that every
out-of-document index is intrinsic C UB: original u8 shift narrowing
makes index 256 behave as index 0 in these C profiles, observed in
four original C control calls; both native status/value entries
still refuse that copied index. Four separate original C UBSan
controls at -1 and width (both widths) genuinely fail with a shift
exponent out of range. Only original-document indices get normal
valid-case C credit.

82,812 actual native calls match the independent model, including
valid index rows 13,113 (32) and 26,229 (64), each tested on both
original C profiles for 78,684 defined C calls. 2,060 out-of-domain
adapter rows, four invalid mode calls and four explicit outside
document-domain status/value controls. Eight actual compiled semantic
mutants detected; two malformed graph controls refused. Actual typed
gate24 one object/two records/zero relocations; exact loaded text
verified. Both raw stack 1,176, conservative 7,648 <=16,384.
All actual native calls replayed on protected 16 KiB host thread,
4 KiB verified caller reserve and two guard faults. Full Linux and
kernel deployment remain HOLD.

```sh
python3 -B tests/linux_sign_extend_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
