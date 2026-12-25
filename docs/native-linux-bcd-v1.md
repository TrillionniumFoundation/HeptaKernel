# Native generic Linux BCD scalar conversion

The exact pinned Linux v7.3.4 `lib/bcd.c` runtime functions
`_bcd2bin` and `_bin2bcd` have ordinary native HIA counterparts:

* `native_linux_bcd2bin_v1(raw:u64)` truncates to unsigned byte and
  implements low-nibble + 10*high-nibble, including invalid BCD digits.
  This is not a validating conversion.
* `native_linux_bin2bcd_v1(raw:u64)` truncates to unsigned 32-bit input,
  exactly preserves the original reciprocal multiplication's unsigned
  32-bit wrap, and returns the original truncated byte.
* `native_linux_bcd_is_valid_u8_v1(raw:u64)` instantiates the original
  header's bcd_is_valid macro on an unsigned-byte argument. It is not a
  replacement for a kernel function symbol, nor a claim about arbitrary
  signed or wider macro argument types.

The runtime _bin2bcd result outside valid decimal 0..99 follows the
actual original 32-bit computation, not a new mathematical decimal
encoding or a claim that such inputs are valid BCD. The test separately
verifies all 100 decimal roundtrip values and original constant-expression
header macros on their corresponding valid domain. Every byte and upper
raw-bit truncation is exercised, along with 0..65535 binary inputs,
all unsigned multiplier overflow boundaries, deterministic wider inputs,
and a separately compiled incorrect reciprocal multiplier.

Exact original definitions and header macros are compiled at O0/O2 and
compared with an independent Python modular integer model. Two ordinary
native builds and ELF exports/ABI, no external dependency/undefined
symbol/relocation, and wrong-multiplier rejection are recorded.

```sh
python3 -B tests/linux_bcd_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-bcd.json
```

Original compiler constant-folding dispatch, wider or signed macro domains,
production RTC or other kernel call-site integration, performance and full
Linux acceptance remain HOLD.
