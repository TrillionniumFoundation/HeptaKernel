# Original Linux C reference for bounded in_aton

This independent native R2 preparation reads and binds exact source bytes. It does not invoke a C compiler, load a subject library, run the original C function, or repeat the HIA author or source campaign. The twelve HIA source-module files match the R2 inventory published at commit 16cbef94e89c1f9c881dfe96dee2b122e1c0610a. This is an independent fixed-input snapshot without a Git clone. The original R1 source, native-input snapshot and first failed compilation remain unchanged.

The HIA revision adds the required trap declaration to the private byte-order function and binds the fixed compiler effect contract as an inert source fixture. The C host lock and source checker now bind that corrected source closure. The exact C wrapper, environment shim, seven original compiled regions and compiler flags remain byte-identical to the reference implementation published at a355ed2c0f7ae75e21f5149b9721c44bd1938729. The native report field C_source_commit refers to those unchanged C compilation inputs; it does not identify the revised host-lock/checker metadata.

## Reference interface

The reference exports reference_linux_in_aton_v1(const unsigned char *source, u64 source_length), returning a u64. Its two physical arguments match the pointer and complete u64 length of native_linux_in_aton_v1's readbuf. The complete admitted source extent must be resident and stable.

A declared extent above INT64_MAX returns 18446744073709551360 before data access. A missing byte needed to complete the original four-group scan returns the same bounded refusal. An empty view is refused without reading it. All source bytes remain unchanged.

The wrapper performs only a necessary-byte admission pass. It does not compute any group value, host/network conversion, or expected result. It reads up to an available NUL or the fourth dot/newline. A resident NUL is sufficient for the original function to pad the remaining groups, and the fourth separator needs no following byte. Neither admission nor the original function requires a NUL in an unused suffix. Once admitted, the wrapper calls the exact retained 342-byte original in_aton body and directly zero-extends its original __be32 result.

reference_linux_in_aton_observations_v1(void) is the second and only other public export. At each wrapper entry, an ordinary private volatile u32 counter is reset to zero. It becomes one immediately before the admitted original call. These are observable volatile stores; the getter performs a volatile load. The fixed -fno-inline flag keeps the original function as a separate top-level call. The getter returns that per-call 0/1 value. The upper 32 bits are fixed zero because the private counter is a u32; they do not observe WARN requests. The counter is not cumulative or a thread-safety mechanism. Tests using this fixture must serialize calls to one loaded reference instance.

The R2 preparation preserves the entire R1 snapshot and process receipts. Its only wrapper change makes the entry counter volatile; the lock and checker also require -fno-inline and explicitly check the observable-counter policy. No new C or HIA execution is used for this correction.

The original function itself is unmodified, including its name. Its retained public declaration and body have hidden visibility; the two reference entrypoints explicitly have default visibility. The call-site counter does not claim instruction-level tracing inside the original function.

## Exact original content used by the C translation unit

All original files are retained in full from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The compilation input consists of the wrapper, one environment-only type shim, and seven exact regions:

| Retained parent | Exact region selected |
| --- | --- |
| include/linux/compiler-gcc.h | Complete CONFIG_ARCH_USE_BUILTIN_BSWAP conditional block |
| include/uapi/linux/swab.h | Complete __HAVE_BUILTIN_BSWAP32__ conditional defining __swab32 |
| include/uapi/linux/byteorder/little_endian.h | Complete __cpu_to_be32 macro |
| include/linux/byteorder/generic.h | Complete ___htonl macro |
| include/linux/byteorder/generic.h | Complete htonl macro |
| include/linux/inet.h | Exact original 40-byte in_aton declaration |
| net/core/utils.c | Exact original 342-byte in_aton definition |

The original configuration block is included after CONFIG_ARCH_USE_BUILTIN_BSWAP is explicitly defined as 1. It defines __HAVE_BUILTIN_BSWAP32__, and the complete original swab32 conditional therefore selects __builtin_bswap32. Its original alternative branch is retained verbatim but is not selected. The original chain is htonl -> ___htonl -> __cpu_to_be32 -> __swab32 -> __builtin_bswap32. No handwritten byte-swap function or reconstructed numeric result substitutes for that chain.

The corresponding architecture byteorder and swab headers, Linux little-endian wrapper header, and Linux swab wrapper header are retained as complete inspected dependency evidence. They are not included wholesale. Neither whole net/core/utils.c nor any whole original header is claimed to be compiled by this fixture. The lock records every compiled region's byte offset, length, SHA256 and Git blob identity, as well as its complete parent identity. It separately identifies the inspected-only complete originals.

## Host environment and compiler contract

The type shim supplies only fundamental fixed-width unsigned types, the __be32 representation, and Sparse's non-runtime __force annotation. Static assertions require eight-bit bytes, 8/16/32/64-bit unsigned types, 32-bit int and unsigned int, LP64 unsigned long, a 64-bit pointer, signed plain char, and little-endian x86_64. The declared compile flags include -fsigned-char, -fvisibility=hidden, -fno-inline, -ffreestanding, -fno-builtin, -nostdinc, -nostdlib and a no-undefined link gate. Explicit GNU __builtin_bswap32 remains available despite -fno-builtin.

The original arithmetic is defined under those asserted types: unsigned int multiply/add and left shift wrap modulo 2^32; *str - '0' lies in [-176,79] and cannot overflow signed int. The full group value is ORed into the shifted word. There is no octet truncation or digit validation. Carriage return, spaces, signs, letters and high-bit bytes remain arithmetic input. Dot, newline and NUL retain their original delimiter behavior.

The C wrapper may read the source during both admission and the original function. Only stable ordinary memory is represented. No claim is made that C and HIA execute equal numbers of loads, or that the source-level C load expression count equals machine-level loads. Protected native observations, actual compiler dependency output, and the loaded ELF export/import gates belong to the later qualification stage.

## Source checker and future dependency gate

tools/check_linux_in_aton_v1_host_reference.py uses only Python's standard library and source bytes. It checks the immutable source-module bindings, all ten complete original parents, seven exact region extractions, the entire wrapper and shim, required compiler flags, and the exact quote-include graph.

The prospective actual compiler dependency set has nine members: one wrapper, one type shim and seven region files. A future compilation must use the pinned argv contract, retain its real -MD depfile, normalize paths through an explicit staging map, and require equality with these nine members. A lexical source check does not count as actual -MD verification. Likewise, the required two public exports and no undefined symbols remain actual ELF gates; they are not claimed to have passed here.

All source and qualification files under the original in-aton-v1 workspace are unchanged. This fixture does not adopt the module into the default runtime, qualify networking, or change the full-Linux acceptance HOLD.
