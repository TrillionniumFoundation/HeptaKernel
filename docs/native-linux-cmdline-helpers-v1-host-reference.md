# Command-line helpers: ordinary C reference source preparation

## Status

This fixture-preparation step writes and checks source bytes only. It does not compile C or HIA, load a subject library, execute original functions, or run a guest. The earlier 5,280 HIA source-interpreter calls remain a separate completed SOURCE_ONLY campaign. The eighteen files frozen for that campaign and its first publication remain unchanged.

The new wrapper is tests/linux_reference/cmdline_helpers_v1.c. Its supplemental identity and environment lock is compatibility/native-linux-cmdline-helpers-v1-host-reference-lock.json. The original seven-file Linux source lock is unchanged. Additional complete fixed originals, host headers, and exact function regions are recorded by the new host lock.

## ABI and original invocation observation

| Public reference | Physical arguments | Result |
|---|---|---|
| reference_linux_parse_option_str_v1 | captured pointer, full u64 length, option pointer, full u64 length | Original boolean, or u64(-256) |
| reference_linux_next_arg_v1 | writable arguments pointer, full u64 length, result pointer, full u64 length | Original next cursor as a relative offset, or u64(-256) |
| reference_linux_cmdline_helpers_observations_v1 | none | Low32 original invocation count; high32 fixed zero |

The two wrappers match the HIA view ABI's four physical words. Every wrapper resets an ordinary volatile u32 counter and increments it immediately before invoking the selected unchanged original function. Admission determines that count, not the function's numeric return. A successful empty-string call can return zero and still have one original invocation. A later harness must pair a real getter call with each wrapper call and preserve both observations.

The getter is not a WARN counter. This source has no kernel warning, usercopy transport, physical memory operation, or guest entry. Calls must be serial while using its ordinary shared observation counter.

## Shape, NUL, and full-root behavior

Both parse views must have complete full-u64 lengths 1..4096. Both must contain a first NUL, including when captured is empty. The argument view for next_arg has the same bounds; its result view must have length 16..4096. Shape checks happen before input loads. NUL admission happens before output reads or writes and before the original invocation.

Every admitted view's entire declared length must be resident. Distinct roots must be disjoint; readonly inputs stable and writable roots exclusively mutable. Short or excessive lengths and missing terminators return 18446744073709551360 and leave complete roots unchanged. Arbitrary pointers, aliasing, races, fault recovery and ownership transitions are outside the contract.

parse_option_str is called with the actual two captured pointers. No synthetic terminator, copy, suffix alteration, case conversion, whitespace trimming, comma splitting, or alternate parser is inserted. The fixed generic strlen and strncmp provide the original search behavior, including the comma-containing candidate continuation rule.

next_arg is called with the actual caller's writable argument root. The wrapper does not run it on a copy or reconstruct its mutations from returned strings. Equals, closing-quote and terminating-space writes remain visible in that original allocation. Original first-NUL suffix bytes and every other untouched argument byte remain caller-owned data.

Only after the original returns are its parameter, value and next pointers converted to offsets from the admitted argument view. All non-NULL returned pointers remain within that same object, including an empty value at its NUL byte. Absent value is represented by UINT64_MAX; a present empty value has a real offset. Metadata bytes 0..7 and 8..15 are published little-endian in that order. No result byte is read, and the complete result suffix after offset 15 is untouched.

The original algorithm's in-place ordering remains in its unchanged body. The reference observes complete final roots and returned pointers through the adapter; it does not instrument each individual original-C load or store. The HIA source campaign's detailed ordered traces are a distinct observation.

## Exact original compilation scope

All Linux originals are from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Every whole file retains exact byte length, SHA256 and Git identity.

The prospective translation unit includes the complete unchanged lib/ctype.c, lib/kstrtox.c and lib/cmdline.c once. Four exact numeric conversion functions are retained from full lib/vsprintf.c so the complete command-line translation unit uses the established source environment. They are not target functions in this component.

| Exact region | Original source | Byte offset | Bytes |
|---|---|---:|---:|
| simple_strntoull | lib/vsprintf.c | 2057 | 610 |
| simple_strtoull | lib/vsprintf.c | 2939 | 147 |
| simple_strtoul | lib/vsprintf.c | 3383 | 122 |
| simple_strtol | lib/vsprintf.c | 3796 | 175 |
| strlen | lib/string.c | 8748 | 117 |
| strncmp | lib/string.c | 6275 | 221 |
| skip_spaces | lib/string_helpers.c | 19743 | 92 |

The latter three are complete byte-exact generic function definitions. No machine-specific string alternative is selected. The wrapper rejects defined __HAVE_ARCH_STRLEN or __HAVE_ARCH_STRNCMP; the compiler flags forbid builtin and loop-pattern library substitution. Full original string.c, string_helpers.c and vsprintf.c remain retained, but their whole translation units are not described as compiled.

The actual original parse_option_str and next_arg bodies are obtained through whole cmdline.c without edits, macro-renaming, or replacement functions. The ctype table and complete original ctype header define byte classifications, including 0xa0 as whitespace. The helper's original comment about hyphens/underscores is not implemented as an extra wrapper transformation.

## Host headers and non-target code

Fourteen ordinary host headers derive from the frozen options reference. Their only edits are the helper include-guard namespace and original-root directory names. Each parent and derived header is byte-bound, with the exact replacement rule recorded. Five whole original headers participate in the prospective compile closure: include/linux/args.h, include/linux/ctype.h, include/linux/kstrtox.h, include/linux/overflow.h and lib/kstrtox.h.

Types are explicitly LP64 with compile-time checks for 8-bit bytes, unsigned and signed 8/16/32/64-bit aliases, 32-bit int, 64-bit long, long long, pointers, size_t and pointer-difference carrier. Plain char is unsigned. GCC narrowing assertions and signed overflow flags are inherited to keep all complete included bodies in their established environment. The helper target's bounded cursor arithmetic does not depend on unbounded signed counter wrap.

The non-target int_pow and copy_from_user declarations have no substitute implementation. The complete fixed original math header and precise prototype identity are retained for the first declaration. Unrelated decimal converters, usercopy bodies, get_option/get_options/memparse and unused conversion routines must be eliminated as hidden sections. They are not called by these wrappers. This fixture does not qualify their behavior.

The original C/header files, original ctype table, checked-overflow macro and function-region bytes are never rewritten. Generic string selection and the environment adaptation are explicit in the lock.

## Required future compiler and dependency gates

The reference requires GCC, GNU C11, LP64, -O2, -funsigned-char, -fno-strict-overflow and -fwrapv. The full flags also require no builtin substitution, no strict-alias assumption, no generated loop-library patterns, no stack protector, hidden visibility, function/data sections, no system include paths or standard libraries, PIC/shared output, section collection, no unresolved symbols, local binding, no build id and a nonexecuting stack. The exact list is in the host lock; no failed flag or gate may be silently removed.

The lexical source preparation has thirty unique staged inputs: one wrapper, three complete original C files, five complete original headers, fourteen host headers and seven exact region files. This is a source-derived inventory, not an observed compiler depfile.

A later actual build must emit and retain -MD/-MF output and require its normalized member set to equal all thirty locked staged inputs. The complete original files that support region extraction and provenance remain source evidence without being miscounted as compiler dependencies. No system header, unbound preinclude, stub or omitted member is allowed.

The final shared object must have zero unresolved symbols and exactly the three public adapter/getter exports listed above. All original and helper symbols must remain hidden. Failure to discard an unrelated section is a real build failure to preserve, not a reason to add a stub or relax the link check.

The HIA native stack policy remains 65536 bytes. This source-preparation result does not establish native stack use, machine-code equality, page-guard behavior, native differential correctness, production adoption, or full Linux acceptance.

## Source links

- [Fixed command-line helpers](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/cmdline.c)
- [Fixed generic strings](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string.c)
- [Fixed skip_spaces](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string_helpers.c)
- [Fixed ctype table](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/ctype.c)
- [Fixed kernel compiler flags](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)

The retained compiler-reference documents originate from the frozen options source preparation and are labelled as parent evidence; they do not assert a new compiler invocation in this step.
