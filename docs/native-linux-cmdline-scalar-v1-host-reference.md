# Ordinary host reference for cmdline scalar HIA v1

This fixture-preparation step prepares differential observation of native_linux_memparse_v1 and native_linux_get_option_v1 using ordinary resident, disjoint host buffers. Only Python model checks and source preparation run in this step; its compiler, C, HIA interpreter, library-load and native-subject counts are zero. Separate component source-interpretation results are recorded independently.

## Fixed material and compile boundary

The source lock retains 17 complete original files from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The wrapper includes unchanged lib/cmdline.c, lib/kstrtox.c and lib/ctype.c once, together with the original lib/kstrtox.h and complete args.h, ctype.h, kstrtox.h and overflow.h headers.

Only the complete simple_strntoull and simple_strtoull function regions of the separately retained 92,468-byte lib/vsprintf.c enter the prospective reference translation unit. Their original offsets, lengths, full-source identity and exact region identities are recorded independently. The whole vsprintf translation unit is not compiled by this design.

Unrelated functions in the retained whole files are excluded from the linked reference using hidden visibility, function/data sections and standard linker garbage collection. Their dependencies receive declarations only, without replacement implementations. The eventual library must have no undefined symbols and exactly two wrapper exports plus the observation getter. The actual -MD dependency file must match every defined C input; complete libraries and loaded text must be retained. No existing gate may be weakened to obtain a successful link.

The int_pow declaration for discarded decimal-converter bodies is checked against the complete fixed include/linux/math.h text embedded as noncompiled prototype evidence in the host lock. It supplies no arithmetic implementation. The get_options/range, next_arg, decimal and from_user functions are not invoked.

## Numerical and memory contract

Compile-time assertions require LP64, eight-bit bytes, 16-bit short, 32-bit int, 64-bit long/long long/pointers and unsigned plain char. They explicitly bind GCC two's-complement narrowing. get_option applies minus to unsigned long long before the int conversion, so the selected numerical path does not rely on signed overflow.

Input length must be 1 through 4096, output exactly 16, and a first NUL must occur inside the input. The complete get_option want_value must equal zero or one. Shape/flag checks precede data access; the bounded NUL scan precedes output access. Refusal returns u64 -256, preserves every output byte and records zero original calls.

Every admitted call invokes the original function once, including empty and no-digit strings. The serial getter reports this admission count; its upper word is fixed zero, with no WARN counter or concurrent-observation guarantee. Input remains unchanged.

memparse writes little-endian u64 value and cursor at offsets 0 and 8. It retains radix selection, full-digit consumption after overflow, saturation and suffix consumption only following a number.

get_option writes its cursor at offset 0. When requested, an aligned local int is initialized from output bytes 8..11 and passed to the original function. The resulting int bits are copied back whenever want_value is true, including an empty string, independently of return status. Empty-input preservation is therefore observed from the original function, not enforced by a wrapper copyback filter. Thus bare minus returns zero, advances to cursor one and publishes value zero. The correct original function leaves the initialized int unchanged for empty strings; want_value zero also preserves bytes 8..15. Bytes 12..15 are always preserved. A success-only or nonempty-only copyback would hide original writes.

All declared views must be resident and disjoint, input must remain stable, and output must be exclusively mutable. This does not qualify kernel command-line integration, physical mappings, usercopy, guests, devices or default runtime adoption.

## Independent catalog

The oracle selects the complete digit token with regex, converts once using Python arbitrary-precision integers, and applies explicit u64 saturation. It does not import the HIA author or mirror its control flow.

There are 6381 unique complete input tuples: 2683 memparse and 3698 get_option, plus three separately labeled incorrect-implementation witnesses. Pure Python checks bind 30 original memparse vectors, 16 original punctuation strings, and deterministic leading/trailing-number projections. Original KUnit functions, random generation, ranges and next_arg tests are not executed.

The catalog retains full captured bytes, initial output and raw flags. It covers numeric power neighborhoods in three radices, suffix thresholds, all 256 bytes at selected positions, negative narrowing, delimiter cursors, high-bit flags, missing NUL, rejected shapes, complete-output preservation and maximum admitted captures. Complete model observations and actual preparation process receipts are saved outside the frozen source tree.
