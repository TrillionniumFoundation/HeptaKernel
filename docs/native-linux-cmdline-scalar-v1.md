# Ordinary command-line scalar parsing in HIA

**Stage: SOURCE_ONLY.** This component implements Linux memparse and get_option numeric/cursor behavior for bounded, stable, disjoint ordinary buffers. Its author and four complete templates have passed source checks. No HIA compiler, native target, original C function, guest or default-runtime integration has executed for this component. Machine stack qualification remains pending under the unchanged 65,536-byte policy.

## Interface and ownership

| Export | HIA arguments | Metadata kinds | Physical words | Effects |
|---|---|---|---:|---:|
| native_linux_memparse_v1 | captured:readbuf, output:mutbuf | [6,7] | 4 | 14 |
| native_linux_get_option_v1 | captured:readbuf, want_value:u64, output:mutbuf | [6,1,7] | 5 | 14 |

Effects 14 mean read, write and trap. Both return u64 and import no external HIA provider.

The complete resident input length must be 1 through 4,096 bytes and include a first NUL. The complete resident output must be exactly 16 bytes. Input is readonly and stable across the parsing passes. Output is exclusively owned and physically disjoint from input. Bytes after the first NUL remain in the complete readonly input root but are never loaded.

For get_option, the **complete u64** want_value must equal 0 or 1; high bits are not masked. memparse has no such physical argument. Wrong lengths, invalid want_value, or missing in-view NUL return HIA_BAD_SHAPE = 18446744073709551360 (u64 -256), preserving all output bytes. Length/flag refusals perform no data access; missing-NUL refusal performs a bounded readonly scan with no stores. These are explicit adapter refusals, not Linux errno results.

| API | Output bytes | Meaning and write condition |
|---|---|---|
| memparse | 0..7 | Saturated value, little-endian u64 |
| memparse | 8..15 | Relative cursor, little-endian u64 |
| get_option | 0..7 | Relative cursor, written on every admitted call |
| get_option | 8..11 | Low32 integer bits, only if want_value=1 and original string is nonempty |
| get_option | 12..15 | Always retained caller bytes |

Every admitted memparse call returns 0 and writes all 16 bytes, including no-digit calls. get_option returns 0 for no integer, 1 for an integer, 2 for an integer plus a consumed comma, or 3 for an integer before an unconsumed range hyphen. An empty original string preserves its value bytes. A nonempty no-digit input writes zero when the value is requested. With want_value=0, bytes 8..15 remain unchanged. HIA never reads output data. Stores are ordinary sequential byte stores; atomic publication is not claimed.

## Exact upstream behavior

The source is pinned to Linux [7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d). The selected entries in [lib/cmdline.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/cmdline.c) call simple_strtoull, retained from the complete [lib/vsprintf.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/vsprintf.c). Integer helpers are in [lib/kstrtox.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.c). The strict kstrtoull entry has different sign, error and tail rules and is not used as a substitute.

Base zero selects hexadecimal only for 0x/0X followed by a hexadecimal digit. Otherwise a leading zero selects octal; other inputs select decimal. No leading whitespace, plus sign or binary prefix is accepted. The converter consumes the full valid digit prefix. In this fixed revision, integer overflow saturates to ULLONG_MAX and scanning continues over every remaining valid digit.

memparse recognizes K/M/G/T/P/E, in either case, as shifts by 10/20/30/40/50/60. It consumes a suffix only after at least one number character. Suffix overflow also saturates and still consumes the suffix. A bare K or E remains unconsumed. The E in 0x2e is a hexadecimal digit.

get_option removes at most one leading minus. Its C expression negates an unsigned u64 value and then converts to int; this adapter retains the resulting low32 bits. A future C reference must assert LP64 widths and the compiler's two's-complement int32 conversion. This is not a signed-overflow arithmetic claim. A lone minus consumes one byte and writes zero when requested. After digits, comma is consumed and range hyphen is left for the caller. Range expansion is outside this component.

The following contract examples are not native observations; each displayed string has a resident terminating NUL.

| API/input | Return | Value or low32 bits | Cursor |
|---|---:|---:|---:|
| memparse empty | 0 | 0 | 0 |
| memparse K | 0 | 0 | 0 |
| memparse 0K | 0 | 0 | 2 |
| memparse 0xg | 0 | 0 | 1 |
| memparse 017 | 0 | 15 | 3 |
| memparse 08 | 0 | 0 | 1 |
| memparse 0x10Krest | 0 | 16384 | 5 |
| memparse 18446744073709551616K | 0 | 18446744073709551615 | 21 |
| get_option empty, want1 | 0 | preserved | 0 |
| get_option -, want1 | 0 | 0 | 1 |
| get_option +, want1 | 0 | 0 | 0 |
| get_option --7, want1 | 0 | 0 | 1 |
| get_option -3,rest, want1 | 2 | 4294967293 | 3 |
| get_option 3-7, want1 | 3 | 3 | 1 |
| get_option 4294967296, want1 | 1 | 0 | 10 |
| get_option 18446744073709551616, want1 | 1 | 4294967295 | 20 |
| get_option -18446744073709551616, want1 | 1 | 1 | 21 |

## HIA construction and source bounds

The 19,293-byte source contains nine functions, 74 blocks, 234 assignment operations, one static byte-store instruction and 74 terminators: 309 executable statements under this counting convention. There are two public entries plus private first-NUL, digit, radix, digit-end, saturated-value, suffix and little-endian store helpers.

After finding the NUL, one pass determines the full digit-end cursor. A separate value pass uses exact multiplication thresholds for bases 8, 10 and 16. It may return saturation early because the end pass has already preserved the cursor. Stable input is essential.

| Base | floor(U64MAX/base) | U64MAX remainder |
|---:|---:|---:|
| 8 | 2305843009213693951 | 7 |
| 10 | 1844674407370955161 | 5 |
| 16 | 1152921504606846975 | 15 |

A multiply-add occurs only after proving that it fits. No division helper is introduced. Source call depth is at most three: public entry, parsing helper, digit helper. There is no recursion. Every input load is at or before the first NUL, at maximum offset 4,095. Output stores have maximum offset 15. Conservative bounds are 12,296 input loads and 16 output stores per admitted call. These are source-level bounds, not machine stack or timing measurements.

The author binds the entire correct template and three exact incorrect templates, including all instructions and CFG edges. Its typed parser checks definitions, local operand types, function/edge/call signatures, effects, reachability, operation and parameter bounds, and acyclic calls. It validates this fixed grammar; it is not a general HIA compiler.

The actual pure author run passed all four templates and refused 35 changed sources. Nineteen malformed sources were independently refused by the typed parser as well. Controls cover guard bypass, changed saturation thresholds, cursor/value errors, duplicate definitions, wrong types/arity, missing targets, unknown calls, removed effects, recursion, unreachable blocks and malformed framing.

| Incorrect variant | Fixed witness | Correct | Wrong |
|---|---|---|---|
| integer-overflow-zero | memparse 18446744073709551616 | MAX/cursor20 | 0/cursor20 |
| consume-bare-suffix | memparse K | 0/cursor0 | 0/cursor1 |
| keep-no-digit-output | get_option -, want1, poisoned value bytes | cursor1/value0 | cursor1/old value |

The third incorrect edit replaces “value requested” with “digits found” at the write branch. The listed witness is one consequence; no claim is made that every other behavior is preserved.

## Locked inputs and future C comparison

Seventeen complete original Linux files are retained with Git and SHA256 identities: cmdline, vsprintf, kstrtox, ctype, selected headers, the cmdline KUnit source and two real consumers. The isolated workspace has 50 fixed baseline files from HeptaKernel e9b680f0c96466f6cf9bde09fb5b20ea61105da3. It is an **independent fixed-input snapshot without .git**, not a complete clone.

The source lock also retains the complete previously published UUID author as a .py.txt data fixture documenting the typed-parser parent. That parent is never imported or executed. The new HIA functions and public semantics are specific to this module.

The actual consumer sources include init/main.c::loglevel and the crash-kernel parsers in kernel/crash_reserve.c. They are readonly evidence, not converted or executed integrations.

The original KUnit source has 30 memparse rows and 16 no-integer get_option patterns. Its lead/tail cases use random bytes. No original KUnit function or random generator has executed. The memparse table specifies the first unconsumed byte, not a complete cursor offset, so the independent oracle must check the full cursor separately. get_options/range/next_arg tests do not establish coverage for this module.

A future host reference may use complete cmdline/kstrtox/ctype originals and these two exact regions from the retained 92,468-byte vsprintf.c:

| Region | Byte offset | Bytes | SHA256 |
|---|---:|---:|---|
| simple_strntoull | 2057 | 610 | 687ca1942c16f2c304ca58967b07e09f5278307d3bb20bbe7edc7ccc110f30d9 |
| simple_strtoull | 2939 | 147 | 79c362fa79b3ad045061cca417031b6d0f690e5ed0de7b37f0f06c147b00454c |

Four additional toul/tol/ntoll/toll regions were inspected and retained separately as provenance. Current compiled_originals and compiled_regions are empty. A later host lock must record actual full-file/region selection, shim semantics, widths, depfile and exports. Compiling two verbatim regions is not compilation of the whole vsprintf translation unit.

## Source reproduction and remaining work

From the component repository:

~~~sh
python3 tools/author_linux_cmdline_scalar_v1.py --check --report /absolute/new/path/author-check.json
~~~

A separate typed Python evaluator interprets the bound HIA as data and denies compiler/target loads, process creation and network operations. It records full roots, scalar flags, source returns, ordered loads/stores, checked shifts and depth. The independent model uses regex prefix selection and exact Python integers. The per-call interpretation budget is 500,000 steps. Source interpretation is not native execution; its memory trace is not an actual host guard-page observation.

The actual pure-source campaign passed **6,381 ordinary cases plus three incorrect-template witnesses**: 2,683 memparse cases and 3,698 get_option cases. It retained 12,768 paired source-attempt/source-return events, complete before/after roots and ordered memory traces. All 337 adapter refusals preserved output; the 6,044 admitted ordinary cases matched the independent numeric/cursor/output model. These admission counts are model/source facts, not observed original-C entries.

The largest observed interpretation used 225,532 steps, 12,289 input byte loads, 16 output byte stores and call depth three. Twenty-five exact source/data inputs were checked before and after the campaign. The four templates were preserved separately. The three incorrect templates produced their specified wrong outputs and differed from the correct independent model.

The actual report is source-eval-r1/report.json, 34,837 bytes, SHA256 e572dedea8bcfec7f671dba64e6ff2df8ce60e4bbccd5e9d2345f54db8ffe922. The complete source journal is 1,122,689 compressed bytes (SHA256 de2e26f7b3bb03b7d90766ba1f93cda4f14320511dd74867b10b57c363e82bb1); the event journal is 324,352 compressed bytes (SHA256 bd3f54118d9183434075c081d59a83cb78a7098d0720978f9272b387291ce397). No target compiler, target library, original C, native target or guest was invoked.

Before this sole source campaign, the evaluator interface was corrected to derive reference admission directly from the complete lengths, NUL and want flag, because the frozen independent catalog exposes the entry count in its model result rather than through a separate helper. The old, unexecuted evaluator and exact one-site revision are retained; HIA, ABI, source lock and catalog bytes did not change.

Native qualification still requires two identical correct compilations, three independently built incorrect variants, the unchanged ordinary ELF/ABI/prelink/full-stack gates, exact original C comparison, complete actual roots and guards, cursor/no-digit/optional-output/recovery observations, and saved replay without new target execution.

get_options list/range expansion, boot command-line integration, user-pointer access, privileged mapping, guest execution and default runtime adoption are outside this batch. Separately stopped project branches remain stopped.
