# Bounded get_options: ordinary C reference source preparation

## Status and scope

This is a source preparation record. The wrapper, fourteen host headers, four exact original function regions and host-reference lock are prepared for review. No compiler, original C function, native HIA function, subject library or guest has been executed for this reference stage. The compiler dependency set and dynamic symbols described here are requirements for a later actual build.

The earlier source-only HIA, author, ABI, Linux source lock, independent catalog, original vectors, interpreter and main component document remain frozen. The 5,183 ordinary source interpretations and three deliberate wrong-source witnesses remain source-only evidence. Creating a C fixture does not turn them into native or original-C observations.

The interface covers stable, exclusive, disjoint resident views. It does not model arbitrary kernel pointers, races, page-fault recovery, usercopy or the complete kernel command-line environment.

## Public reference interface

    reference_linux_get_options_v1(
        const u8 *captured, u64 input_length,
        u64 raw_nints, u8 *output, u64 output_length) -> u64

    reference_linux_cmdline_options_observations_v1(void) -> u64

The first function has five physical arguments, matching the public HIA adapter's readbuf/u64/mutbuf layout. It returns the original stopping offset on admission, or u64(-256), 18446744073709551360, on adapter refusal.

Every wrapper entry resets a volatile u32 original-entry counter. The counter increments immediately before the single unchanged get_options call. The getter returns that counter in low32 and a fixed zero in high32. There is no WARN counter. A later campaign must call the getter immediately after each wrapper call and record its result separately.

The counter depends on admission. Admitted count-only calls, negative/one quick paths, syntax stops, range stops, zero counts and wrapped negative counts all enter the original once. A return value of zero does not imply rejection or zero original entries.

## Admission and data access

The wrapper first checks input length at most 4096, output length 4..4096, and positive projected nints no greater than floor(output_length/4). It interprets the low32 of raw_nints as signed int32 under the fixed GCC profile. The full raw u64 remains a harness/model observation.

For nints<0 or nints==1, the original loop is skipped. The wrapper does not scan or load captured data, accepts an empty input view or missing NUL, and still calls the original to publish its count of zero.

For nints==0 or nints>=2, the wrapper requires a first NUL in the declared input. Input length zero refuses without an input load. A missing-NUL scan reads only the bounded input and refuses before any output data access. All shape and admission refusals leave the entire output unchanged and keep the entry counter zero.

The actual original captured pointer is passed directly to get_options. No input copy, suffix rewriting, synthetic terminator or parser replacement is used. The unchanged conversion path remains within the first NUL. Bytes after that NUL are retained and ignored.

The quick path returns known offset zero without pointer subtraction. This avoids subtracting empty-view pointers while retaining the original quick return and no-input-read behavior. All other admitted calls have a real nonempty captured object, and the original return pointer remains in that object.

## Complete output observation

The wrapper allocates an aligned local array of 1024 int values. Shape admission ensures that at most 1024 complete int slots are visible.

Before the original call, every complete visible slot is initialized from the existing caller bytes using bytewise little-endian loads. Conversion to int follows the explicitly asserted GCC signed32 profile. The original operates on that aligned array.

After the original returns, every complete visible slot is copied back unconditionally. The wrapper does not filter by a status code, a nonnegative count, the number reported in slot 0, or the supplied nints capacity. This exposes uncounted attempted writes, range writes followed by a stopping guard, and nonempty no-digit writes of zero.

For example, -5-a leaves the original's five negative values and the following uncounted zero attempt visible; 5-a retains the attempted 5 despite a reported count of zero. Wrapped count-only results preserve their exact low32 bit pattern.

Output lengths need not be multiples of four. The trailing one to three bytes are never loaded or stored by the transport. Complete slots beyond those written by the original retain their initialized values. The adapter therefore preserves the complete final output root, including poison and unused suffix bytes.

The transport may read and rewrite unchanged complete slots. It does not claim that its individual stores equal the HIA's stores or the original's direct-pointer store sequence. Its observation is the final complete resident roots and returned cursor. Raw-pointer aliasing and concurrent observers are excluded by the ABI.

## Exact original code and selected regions

The fixed Linux source is gregkh/linux at commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

The prospective translation unit includes these whole, unchanged files once:

- lib/ctype.c
- lib/kstrtox.c
- lib/cmdline.c

It also includes these four complete, unchanged function regions from the retained full lib/vsprintf.c:

| Function | Byte offset | Region bytes |
|---|---:|---:|
| simple_strntoull | 2057 | 610 |
| simple_strtoull | 2939 | 147 |
| simple_strtoul | 3383 | 122 |
| simple_strtol | 3796 | 175 |

Every region is checked against its exact source offset, length and SHA256. The full original vsprintf.c is retained. It is not claimed to be a whole compiled translation unit.

The original get_options and private get_range bodies are not copied into a replacement implementation. The original get_option, magnitude parser, ctype table, checked-subtraction macro and four conversion functions provide their actual source behavior.

Five whole original headers are in the prospective include closure: include/linux/args.h, include/linux/ctype.h, include/linux/kstrtox.h, include/linux/overflow.h and lib/kstrtox.h. Other complete originals in the source lock remain retained evidence but are not described as compiler dependencies.

Fourteen host headers supply explicit LP64 types, compiler attributes, constants, declarations and wrappers around those exact original headers. They originate from the frozen ordinary scalar fixture; only their include-guard namespace and original-root path change. No arithmetic or parser implementation is substituted. In particular, check_sub_overflow comes from the whole unchanged original overflow header.

Non-target definitions from the whole source files are hidden and must be discarded by the fixed linker section collection. The declaration of int_pow is only for discarded decimal-converter code; its complete original prototype source is embedded and identity-checked in the host lock. The fixture supplies no replacement implementation. The unrelated from_user declarations likewise have no transport implementation and are not called.

## Signed arithmetic and compiler profile

The future reference requires LP64: 8-bit bytes, 32-bit int, 64-bit long, long long, pointers and size_t. It requires GCC's documented two's-complement signed conversion profile. Explicit compile-time assertions cover unsigned32 and unsigned64 narrowing, unsigned-long conversion, signed long and unsigned plain char.

The complete fixed Linux Makefile is retained. It specifies -fno-strict-overflow. This component explicitly requires both:

    -fno-strict-overflow -fwrapv

These flags apply to the unchanged original ordinary signed expressions, including i++, i += range_nums - 1, INT_MAX - i and the final i - 1. Their signed32 wrap is part of this reference contract. No no-overflow assumption or smaller input cap is used to remove reachable counter wrap.

Checked subtraction is a separate operation. The original check_sub_overflow still computes whether the exact endpoint difference fits signed32 and applies the source's directional clamp. -fwrapv does not replace that check with ordinary modulo subtraction.

The fixed recipe also requires GNU C11, -O2, unsigned plain char, no builtin substitutions, no strict-alias assumptions, no generated loop-library patterns, hidden visibility, function/data sections, no system include paths or standard libraries, a shared PIC image, section collection and no undefined symbols. The actual compiler identity and complete command must be recorded when that later stage runs.

No alternative flags may silently remove the signed-wrap profile or weaken a failed dependency/symbol gate.

## Future exact build gates

The lexical include walk contains 27 unique files:

- one wrapper;
- three complete original C files;
- five complete original headers;
- fourteen host headers;
- four exact original function-region files.

This is a prospective lexical closure, not an observed compiler depfile. A later build must emit -MD -MF, retain the original dependency-file bytes, resolve every dependency to the locked source layout, and require equality with all 27 members. No system header, injected preinclude, replacement source or omitted dependency is accepted.

The resulting shared object must expose exactly these two dynamic symbols:

- reference_linux_get_options_v1
- reference_linux_cmdline_options_observations_v1

It must have zero unresolved symbols. A failure to discard unrelated hidden code or satisfy the no-undefined link is a real failure to preserve; it must not be bypassed by stubs or relaxed flags.

The future native campaign must retain full captured/output roots, original raw_nints, guards, attempt/return events and immediately paired getters. It must reuse the separately reviewed HIA build and retain actual C arguments, dependency files, symbols and machine-code identities. None of those execution results exists at this source-preparation stage.

## Sources

- [Fixed get_options/get_range](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/cmdline.c)
- [Fixed conversion functions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/vsprintf.c)
- [Fixed integer parser](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.c)
- [Fixed checked-arithmetic header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/overflow.h)
- [Fixed Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)
- [GCC code generation options](https://gcc.gnu.org/onlinedocs/gcc-12.5.0/gcc/Code-Gen-Options.html)
- [GCC signed integer conversions](https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html)
- [GCC checked arithmetic builtins](https://gcc.gnu.org/onlinedocs/gcc/Integer-Overflow-Builtins.html)
