# Ordinary generic Linux hexadecimal conversion, v1

The pinned Linux v7.3.4 `lib/hexdump.c` and `include/linux/hex.h` provide
the exact original source and helper identities. Three ordinary native
HIA exports implement the generic byte-conversion semantics:

* `native_linux_hex_to_bin_v1(raw:u64)` truncates to the low byte and
  returns 0..15 or UINT64_MAX (-1). The HIA arithmetic follows the
  original's low-32-bit masks and logical shifts without
  input-dependent source-level branches or indexed tables.
* `native_linux_hex2bin_v1(mutbuf,readbuf,count:u64)` converts exactly
  count pairs, without a NUL convention. It actually imports the native
  digit provider. Bad high or low digit returns -EINVAL (-22 in u64
  two's complement). Previously completed bytes stay written, while the
  current and later bytes are untouched, exactly as the original.
* `native_linux_bin2hex_v1(mutbuf,readbuf,count:u64)` writes lowercase
  two-digit ASCII bytes and returns the end offset 2*count. It does not
  append a terminating NUL.

Both buffer operations require disjoint live views and count <=32768, with
input/output extents sufficient for their full specified ranges. Invalid
capture returns 0x8000000000000000 before mutation/dereference. Count zero
returns 0 without accessing either pointer. The malformed-capture status is
an ordinary adapter contract, not a behavior of the unbounded original C.

Exact extracted original C definitions, data tables, and actual retained
hex header helper are compiled at O0/O2. Independent byte conversion models,
all 65,536 ordered two-byte input pairs, every possible digit byte, high
raw bits, cap edges, guard pages, read-only inputs, untouched prefix/suffix
canaries, bad digit partial output, and malformed capture are tested.
The HIA buffer caller's two actual PLT32 relocations to its digit provider
and ABI are validated; final ordinary static symbolic linkage has no
remaining relocation, external dependency or undefined import. Missing
provider linking fails. A changed, separately compiled digit provider
that mishandles lowercase is linked with the byte-identical caller and
detected by the original C and independent model.

The scalar digit ELF disassembly has two checked shift-control instructions;
both load the fixed constant shift 8, rather than the input digit, before
the compiler's shift safety test. This is only a structural observation
on that exact ordinary object. No timing/side-channel or key-processing
qualification is asserted. The work does not process any keys.

```sh
python3 -B tests/linux_hex_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-hex.json
```

Hex dump formatting/log output, upper-case helper export variants, kernel
call-site integration, timing, architecture variants and complete Linux
acceptance remain HOLD.
