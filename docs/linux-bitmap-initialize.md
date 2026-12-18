# HIA bitmap initialization

`src/linux_bitmap_initialize.hepta.in` implements two mutable-view adapters for
the 64-bit storage behavior of Linux `bitmap_zero` and `bitmap_fill`:

| HIA entry | Write value | Return |
| --- | --- | --- |
| `native_linux_bitmap_zero(mutbuf, u32)` | `0x00` | `u32` status |
| `native_linux_bitmap_fill(mutbuf, u32)` | `0xff` | `u32` status |

Both write exactly `8 * ceil(nbits / 64)` bytes. The entire final word is
initialized, including padding bits. Bytes beyond that extent retain their
original values. An empty bitmap succeeds without accessing its pointer.

The implementation first checks the bit count, then the mutable-view length,
and only then starts storing bytes. A short view returns status 2 without a
partial write. Counts above `4294967232` return status 1 without touching the
view; these are the values for which the reference's unsigned-int rounding
would overflow. Successful initialization returns status 0. The accepted
count is widened before arithmetic, and the byte loop has a bounded index.

The Linux reference is `include/linux/bitmap.h` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` of `gregkh/linux` (blob
`7df1573a409c3c4959d119c337672965e27d5102`). Its functions return `void`.
The HIA entries have explicit `native_linux_` names, a pointer/length mutable
view and a status result; the ABI contract is recorded in
`compatibility/linux-bitmap-initialize-abi.json`. The caller must provide an
exclusive valid view. These byte stores do not provide concurrent atomicity.

## Observed validation

The fixed, previously qualified HIA compiler produced identical 3,200-byte
ELF objects in two separate invocations. Full canonical ELF and 672-byte HIA
metadata validation confirmed two mutable-view exports, zero imports and zero
external CALL relocations. The exported signatures are `(mutbuf,u32)->u32`
with `write,trap` effects.

One GCC link and one native process exercised 3,842 calls: 2,476 successful
initializations, 1,238 short-view rejections and 128 count rejections. The
harness covers 206 ordinary bit counts, three memory placements and three
view shapes. It compares complete writable mappings, including unchanged
surrounding bytes; the run compared 15,614,208 bytes. Separate empty-view
checks use null and inaccessible-page addresses without accessing them.

The original methods, streams, reports, object, native test executable and
archive are under `validation/linux-bitmap-initialize-native-8180`.
`tests/linux_bitmap_initialize_native.c` is the byte-result oracle. Its
expected write extent is computed independently with widened C arithmetic.
This is primitive validation. Kernel call-site integration, the upstream
Linux test suite, performance evaluation and complete Linux acceptance
remain open.
