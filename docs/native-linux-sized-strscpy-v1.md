# Ordinary generic Linux sized_strscpy: scalar and aligned-word profiles

The two ordinary native HIA exports implement the pinned Linux v7.3.4
`sized_strscpy` C function's return and destination semantics under the
following explicit x86-64 little-endian source profiles:

* `native_linux_sized_strscpy_scalar_v1`: the scalar loop selected by
  KMSAN, or by either unaligned pointer when efficient-unaligned and DCACHE
  access are disabled. On finding NUL, copy through NUL only.
* `native_linux_sized_strscpy_aligned_v1`: selected by both pointers
  being 8-byte aligned, KMSAN off, and DCACHE access disabled. The caller
  must establish those pointer-alignment and selection preconditions.
  If the NUL occurs inside a full word, bytes through the end of that
  word are zeroed, exactly as the original x86 word mask does. NUL in the
  scalar tail is copied without any extra zero padding.

Both accept logical parameters (mutable destination, disjoint read-only
source, count:u64). The aligned export's caller-selected profile is not a
claim that the HIA code can inspect raw pointer addresses. A checked adapter
requires count <=65536 and count bytes captured in both views before copying.
A malformed capture returns 0x8000000000000000 without touching either view.
The original C return for count==0 or count>INT_MAX has precedence over
capture validity: -E2BIG, represented as u64 two's complement. For nonempty
valid captures, a NUL before count returns its offset; otherwise the final
destination byte is forced to NUL and -E2BIG is returned. No pointer escapes
and overlapping source/destination views are outside the disjoint ABI.

The exact original `lib/string.c`, `arch/x86/include/asm/word-at-a-time.h`
and `include/linux/wordpart.h` are retained with SHA-256 and Git blob
identities. The test extracts only the exact original C definition and pure
x86 64-bit word operations; the kernel exception-table/unaligned load path
is not compiled or executed. The shim supplies an aligned native word load,
ordinary ctz, and scalar Linux configuration macros. The libc endian macro
is explicitly undefined to select the original little-endian C branch.
The warning side effect of WARN_ON_ONCE is not represented; the predicate,
early return, and untouched buffers are verified.

Replay:

```sh
python3 -B tests/linux_sized_strscpy_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-strscpy.json
```

The test verifies two duplicate native compilations, ELF exports/ABI, absence
of external dependencies/relocations, both O0/O2 original C builds per profile,
an independent byte oracle, exact destination and untouched canaries,
truncation and zero padding, invalid/no-access/error precedence, and a
separately compiled wrong-word-padding control. It additionally tests the
ordinary non-KMSAN configuration with unaligned pointers where the original
selects its scalar loop.

Not qualified: CONFIG_DCACHE_WORD_ACCESS, efficient-unaligned page crossing,
big-endian and 32-bit word variants, warning logging, production dispatch,
kernel runtime, performance and full Linux acceptance (HOLD).
