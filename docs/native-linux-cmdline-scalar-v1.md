# Ordinary command-line scalar parsing in HIA

**Stage: SOURCE_AND_NATIVE_QUALIFIED.** This component implements Linux memparse and get_option numeric/cursor behavior for bounded, stable, disjoint ordinary buffers. Source interpretation, actual HIA machine-code calls against the fixed original C algorithms, guarded memory observations, and two independent saved-result replays have passed. The correct implementation made 6,524 calls; three separately compiled incorrect implementations supplied distinguishing witnesses. Both exports and all four builds passed the unchanged 65,536-byte stack policy. The source-only publication is [ae6cea15772e17872bd7b92c451bfc6a5f86db61](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ae6cea15772e17872bd7b92c451bfc6a5f86db61); its original reports remain separate. Default runtime adoption remains false and full Linux acceptance remains HOLD.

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

get_option removes at most one leading minus. Its C expression negates an unsigned u64 value and then converts to int; this adapter retains the resulting low32 bits. The actual C reference asserts LP64 widths and the compiler's two's-complement int32 conversion. This is not a signed-overflow arithmetic claim. A lone minus consumes one byte and writes zero when requested. After digits, comma is consumed and range hyphen is left for the caller. Range expansion is outside this component.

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

## Locked inputs and original C comparison

Seventeen complete original Linux files are retained with Git and SHA256 identities: cmdline, vsprintf, kstrtox, ctype, selected headers, the cmdline KUnit source and two real consumers. The isolated workspace has 50 fixed baseline files from HeptaKernel e9b680f0c96466f6cf9bde09fb5b20ea61105da3. It is an **independent fixed-input snapshot without .git**, not a complete clone.

The source lock also retains the complete previously published UUID author as a .py.txt data fixture documenting the typed-parser parent. That parent is never imported or executed. The new HIA functions and public semantics are specific to this module.

The actual consumer sources include init/main.c::loglevel and the crash-kernel parsers in kernel/crash_reserve.c. They are readonly evidence, not converted or executed integrations.

The original KUnit source has 30 memparse rows and 16 no-integer get_option patterns. Its lead/tail cases use random bytes. No original KUnit function or random generator has executed. The memparse table specifies the first unconsumed byte, not a complete cursor offset, so the independent oracle must check the full cursor separately. get_options/range/next_arg tests do not establish coverage for this module.

The actual host reference compiles the complete cmdline/kstrtox/ctype originals and these two exact regions from the retained 92,468-byte vsprintf.c:

| Region | Byte offset | Bytes | SHA256 |
|---|---:|---:|---|
| simple_strntoull | 2057 | 610 | 687ca1942c16f2c304ca58967b07e09f5278307d3bb20bbe7edc7ccc110f30d9 |
| simple_strtoull | 2939 | 147 | 79c362fa79b3ad045061cca417031b6d0f690e5ed0de7b37f0f06c147b00454c |

Four additional toul/tol/ntoll/toll regions were inspected in the source-stage provenance. The original source-stage lock keeps that historical classification. The separately retained native host lock records the actual three complete source selections, two verbatim regions, explicit shims, width assertions, exports and compile flags. The actual -MD dependency output resolves exactly 25 copied files. The linked C reference has only the two wrapper exports and the observation getter, with no unresolved imports. The whole vsprintf translation unit is not compiled.

The C wrapper initializes its aligned local int from the caller's value bytes and, whenever want_value=1, unconditionally copies it back after the original call, including empty input and return zero. This retains original no-write behavior while exposing any changed final value; a pre-native wrapper revision removed a condition that could have hidden an original empty-input write. The complete input, all 16 output bytes and both surrounding guards are observed. These transport copies observe final values, not intermediate C write traces. Original-entry counts follow resident lengths, the full flag and in-view NUL admission, independently of numeric success or return zero. The getter's upper word is fixed zero; no WARN counter is claimed.

## Source interpretation and its original history

From the component repository:

~~~sh
python3 tools/author_linux_cmdline_scalar_v1.py --check --report /absolute/new/path/author-check.json
~~~

A separate typed Python evaluator interprets the bound HIA as data and denies compiler/target loads, process creation and network operations. It records full roots, scalar flags, source returns, ordered loads/stores, checked shifts and depth. The independent model uses regex prefix selection and exact Python integers. The per-call interpretation budget is 500,000 steps. Source interpretation is not native execution; its memory trace is not an actual host guard-page observation.

The actual pure-source campaign passed **6,381 ordinary cases plus three incorrect-template witnesses**: 2,683 memparse cases and 3,698 get_option cases. It retained 12,768 paired source-attempt/source-return events, complete before/after roots and ordered memory traces. All 337 adapter refusals preserved output; the 6,044 admitted ordinary cases matched the independent numeric/cursor/output model. These admission counts are model/source facts, not observed original-C entries.

The largest observed interpretation used 225,532 steps, 12,289 input byte loads, 16 output byte stores and call depth three. Twenty-five exact source/data inputs were checked before and after the campaign. The four templates were preserved separately. The three incorrect templates produced their specified wrong outputs and differed from the correct independent model.

The actual report is source-eval-r1/report.json, 34,837 bytes, SHA256 e572dedea8bcfec7f671dba64e6ff2df8ce60e4bbccd5e9d2345f54db8ffe922. The complete source journal is 1,122,689 compressed bytes (SHA256 de2e26f7b3bb03b7d90766ba1f93cda4f14320511dd74867b10b57c363e82bb1); the event journal is 324,352 compressed bytes (SHA256 bd3f54118d9183434075c081d59a83cb78a7098d0720978f9272b387291ce397). That source-only campaign invoked no target compiler, target library, original C, native target or guest.

Before this sole source campaign, the evaluator interface was corrected to derive reference admission directly from the complete lengths, NUL and want flag, because the frozen independent catalog exposes the entry count in its model result rather than through a separate helper. The old, unexecuted evaluator and exact one-site revision are retained; HIA, ABI, source lock and catalog bytes did not change.

## Actual native qualification

The public build target produced identical object bytes in two subject compilations. The correct source is unchanged at 19,293 bytes, SHA256 90424ceaf4956b9ecdd5ed8e93ad82a649d083e9faf1731af4d3baf9211be43e. The resulting object is 17,768 bytes, including 16,292 text bytes and 672 metadata bytes; the linked HIA library is 26,200 bytes. The ordinary ELF, physical ABI, prelink and complete static stack checks passed. The native campaign explicitly reused this correct build and built the three incorrect sources separately.

| Export | Body stack bytes | Entry path including return address | Policy reservation bytes |
|---|---:|---:|---:|
| native_linux_memparse_v1 | 4,344 | 4,352 | 17,152 |
| native_linux_get_option_v1 | 5,000 | 5,008 | 19,120 |

All four actual builds have these bounds. Each policy reservation is 3 times the complete entry path plus 4,096 bytes, below the unchanged 65,536-byte limit. Across the correct and three incorrect builds there were eight subject compiler invocations and four admission-gate compiler invocations. The original C reference was compiled once. Four HIA subject libraries and one C reference library were loaded; protected children inherited their target libraries.

| Actual observation | Count |
|---|---:|
| Ordinary correct HIA calls | 6,381 |
| Buffer geometry calls | 96 |
| Same-allocation reuse calls | 10 |
| Protected host-child calls | 37 |
| All correct HIA calls | 6,524 |
| Compiled incorrect HIA calls | 3 |
| All HIA calls | 6,527 |
| Original-C wrapper calls | 6,527 |
| Observation-getter calls | 6,527 |
| Actual selected original algorithm entries | 6,132 |
| HIA/wrapper/getter entries combined | 19,581 |
| Attempt/return records | 39,162 |
| Separate input-update records | 7 |
| Independent allocation occurrences or mappings | 26,080 |
| Frozen native inputs | 97 |
| Native artifact files | 539 |

The original-entry total is 6,044 admitted ordinary calls, 72 admitted geometry/reuse calls, 13 admitted protected calls and three incorrect witnesses. Empty and no-digit admitted calls still enter the original algorithm. Shape, full-flag and missing-NUL adapter refusals do not. Every wrapper is paired with its getter before another selected original entry. Source interpretation, call events, data updates and static decoder invocations are counted separately.

The geometry and reuse campaign observes complete roots and guards with all byte alignments. Three reuse sequences retain their original allocations across ten calls. Seven explicit input updates connect each prior postimage to the next preimage without resetting output or guards. They include success/refusal/recovery and requested-value to unrequested-value transitions.

The 37 protected calls use ordinary host mappings in isolated fork children: 13 admitted resident cases, 20 raw-ABI shape/flag no-access negatives, and four missing-NUL negatives with readable input and inaccessible output. The latter 24 cases are explicitly negative raw-ABI tests. They are not claims that huge declared views were allocated. Each child exited normally with complete empty stdout/stderr. The campaign retained 148 three-page mappings, with all 606,208 accessible middle-page bytes observed before and after; inaccessible guard-page bytes were not read or claimed observed. The actual signed mmap fd=-1 and full u64 arguments remain intact.

Coverage includes the 4,096-byte input boundary, NUL at the last resident byte, long overflowing digits with the exact stopping cursor, empty input, a sole minus, incomplete hexadecimal prefixes, suffix saturation, full-width flags and unrequested value preservation. Before/after observations do not measure intermediate stores or establish concurrency safety.

## Two independent saved-result replays

Root and producer separately ran the public saved-result reader against the same native report. Each replay passed 180 malformed-record rejection controls, rechecked four original builds and eight export paths, bound 25 original C dependencies, and retained 666 read-input identities. Both replay the complete stored calls, buffers, updates, child process observations, compiler artifacts and source identities.

Each replay ran four pinned static decoder programs and rejected four execution probes. It invoked no new HIA subject, original C wrapper, getter, compiler, target library or target/protected child. The report field is explicitly new_target_child_processes=0; the four decoder subprocesses are separately recorded. An earlier pre-native report-label revision and its complete original source/preflight records remain retained.

| Actual report | Bytes | SHA256 |
|---|---:|---|
| build-r1/report.json | 8,106 | 96efc7452f21fded5148f91e73bf18fe868f5dcaf6da1762f7c18a98a8c80e4d |
| native-r1/report.json | 311,813 | a0ecb913e14ac9387bb85d1f68180bebe084e8e5418c0d5541b226ec750afecf |
| root-replay-r1/report.json | 237,619 | 5075409697f8399d962c9eac420a08874f30122512eb27afb3fff87e3a93f3fe |
| producer-replay-r1/report.json | 237,623 | 49a25a19c52631fb59e3fc4d8bc07ffe189d653138ff7a01e327c1c75b45f411 |

The corresponding durable processes are 1a2c2ed381b-49c7-189bc, 1a2c2eded61-49c7-189e1, 1a2c2f0ef26-49c7-18a36 and 1a2c2f0ff00-49c7-18a3a. All four ended with exit code zero and complete stdout/stderr. Their original requests, starts, authoritative terminal states and full streams remain retained.

## Public reproduction targets

Invoke from the component repository with the pinned, already qualified compiler profiles and fresh output directories:

~~~sh
make -f tools/linux_cmdline_scalar_v1.mk build-native-linux-cmdline-scalar-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/absolute/pinned/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/pinned/disjoint \
  CMDLINE_SCALAR_BUILD_OUTPUT=/absolute/new/build

make -f tools/linux_cmdline_scalar_v1.mk native-linux-cmdline-scalar-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/absolute/pinned/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/pinned/disjoint \
  CMDLINE_SCALAR_BUILD_REPORT=/absolute/new/build/report.json \
  CMDLINE_SCALAR_OUTPUT=/absolute/new/native

make -f tools/linux_cmdline_scalar_v1.mk verify-native-linux-cmdline-scalar-v1 \
  PYTHON=/usr/bin/python3.14 \
  CMDLINE_SCALAR_SAVED_REPORT=/absolute/new/native/report.json \
  CMDLINE_SCALAR_REPLAY_OUTPUT=/absolute/new/replay
~~~

The saved reader binds the original absolute artifact paths and frozen source bytes. A retained archive provides those complete original bytes and a standalone full-member integrity reader; it is not an automatically relocated native checkout. Main explanatory prose is excluded from the 97 runtime inputs; the host-reference contract remains included. Final documentation updates do not rewrite the original source-stage or native observations.

## Remaining integration scope

get_options list/range expansion, boot command-line integration, user-pointer access, privileged mapping, guest execution and default runtime adoption are outside this batch. Separately stopped project branches remain stopped.
