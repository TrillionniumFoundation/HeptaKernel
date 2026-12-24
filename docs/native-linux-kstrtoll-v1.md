# Bounded Linux kstrtoll HIA source candidate

## Status and current gap

This is an **unexecuted source candidate**. No project process, source suite, HIA interpreter, compiler, decoder, gate, library load, native call, guest or default-runtime path has been executed for this candidate. Immutable Git creation, complete source reads, text comparisons and exact-integer review do not qualify execution.

The named signed conversion was absent from the inspected 68e55768561beff385c221d11e85af73653f0fe0 inventory: complete src, tools, tests, compatibility and docs directory listings and read-only queries for kstrtoll, kstrtol and strtoll found no existing implementation. This identifies the missing named interface without claiming that every differently named parser was audited. The approved kstrtoull source was subsequently published at ff014bc0435d1bfbe0c79aae41fd5b90179b7535 with its HIA and interpreter parents unchanged.

This component adds ordinary signed value conversion. It does not add a sysfs endpoint, module-parameter route, syscall, device, live-pointer acquisition or default runtime integration. Existing completeness flags and acceptance gates are unchanged. The complete original unsigned source and evidence remain separate.

## Exact ABI and supported domain

Export: native_linux_kstrtoll_v1(captured:readbuf, raw_base:u64, output:mutbuf) -> u64.

The existing Disjoint profile is retained: parameter codes [6,1,7], five flattened words, result code 1, effect mask 14 (read/write/trap), metadata contract 1, one export and zero imports. One ABI record would occupy 352 bytes. The four private helpers require respectively two, four, one and four flattened words. There is no allocation or retained view.

Input and output must be stable resident byte views; the mutable output must be disjoint from the input. This is a caller contract, not runtime pointer validation, physical-fault recovery or concurrent ownership.

Admission order is: exact eight-byte output; captured length 1..4096; raw_base reduced modulo 2^32 and at most 16; first NUL within the complete captured view; then the signed Linux parsing contract. Shape, unsupported base and missing-NUL failures return full-u64 -EINVAL with both complete roots preserved.

The 4096-byte cap and bounded NUL admission belong to this wrapper. Linux C instead requires an accessible NUL-terminated string. No equivalence is claimed outside the wrapper's explicit domain. The preliminary scan can read bytes before the first NUL that the C digit loop would not reach after a lexical error; identical C load order is not claimed. The HIA never loads bytes after the first NUL.

Success writes all eight little-endian two's-complement signed-result bytes and returns status zero. Negative results, including -22 and -34 as numeric data, are distinguished from errno by the separate status. Every failure preserves the entire output root; every call preserves the entire readonly input root. Eight ordered byte stores do not form a hardware-atomic transaction.

## Pinned Linux behavior

The fixed source is gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, lib/kstrtox.c, complete blob bac1c057e1b0daade671176d252c0e4a1ae73c89. Eighteen complete selected Linux files are locked: implementation and upstream tests, public/private conversion headers, ctype table/macros, argument macros, checked-overflow definitions, type widths and errno headers. These are complete selected semantic files, not a preprocessed whole-Linux include closure.

The negative branch of the pinned kstrtoll calls _kstrtoull(s + 1, base, &tmp) directly. The nonnegative branch calls kstrtoull(s, base, &tmp), which permits one leading plus. Thus exactly one optional plus or minus is admitted. -+, +-, -- and ++ are rejected, as are leading whitespace and a sign without digits. Negative zero succeeds.

Base zero selects hexadecimal only when 0x or 0X has a following hexadecimal digit; otherwise a leading zero selects octal and other input selects decimal. Explicit base 16 strips a 0x prefix even without a following digit, after which no-digit admission rejects it. The same rules apply after the one optional sign.

Normalized bases 0..16 are included. Base 1 intentionally preserves the pinned implementation's nonempty all-zero digit strings, including one optional sign and one trailing newline. Nonzero digits fail. Normalized bases above 16 are outside this supported Linux contract and are refused before input loads; no undefined-base result is invented.

The order of failure checks is essential. Unsigned64 magnitude overflow is sticky and wins before no-digit or trailing-character errors; its private accumulator saturates to ULLONG_MAX. Only after that unsigned parser accepts the complete token does kstrtoll check the signed range. Positive magnitudes through 9223372036854775807 are accepted; negative magnitudes through 9223372036854775808 are accepted. This is the fixed x86-64 two's-complement interpretation of the pinned casts.

Examples from the fixed literal table:

| Captured token before NUL | Base | Status | Signed output on success |
|---|---:|---|---:|
| -0 | 10 | 0 | 0 |
| 9223372036854775807 | 10 | 0 | 9223372036854775807 |
| -9223372036854775808 | 10 | 0 | -9223372036854775808 |
| 9223372036854775808 | 10 | ERANGE | preserved |
| -9223372036854775809 | 10 | ERANGE | preserved |
| 9223372036854775808! | 10 | EINVAL | preserved |
| -9223372036854775809! | 10 | EINVAL | preserved |
| 18446744073709551616! | 10 | ERANGE | preserved |
| -18446744073709551616! | 10 | ERANGE | preserved |
| -0x8000000000000000 | 0 | 0 | -9223372036854775808 |

Exactly one trailing LF is allowed before the first NUL. CRLF, extra newlines and other suffixes fail. Bytes after the first NUL are ignored.

## Implementation and independent model

The candidate has five functions, 53 blocks and 235 instructions. All 346 block-parameter and result definition names are unique across their complete functions. Function parameters coincide with the required entry block parameters, as in the original profile. These are source-text facts, not compiler acceptance.

The NUL, bounded-byte and digit helper functions are whole-function renames of the approved unsigned HIA a87252559eed7a75df1cb85fc1a9c509abd03924. The unsigned digit loop, checked multiply/add, saturation, sticky flag and eight-byte publication remain intact. Radix admission skips at most one sign. After successful trailing syntax, the original input's first byte chooses the signed magnitude limit. Negation uses unsigned int.sub.wrap(0, magnitude), so the signed minimum requires no signed intermediate overflow.

For value = hi * 2^32 + lo and radix b <= 16, multiplication overflow is exactly:
hi * b + ((lo * b) >> 32) > 2^32 - 1.
That intermediate is at most 2^36 - 1. If multiplication fits, digit-addition overflow is exactly wrapped_sum < product. Either overflow sets the private value to ULLONG_MAX and the sticky flag to one. Later valid digits preserve that state until ERANGE.

The independent Python reference imports neither author nor HIA. It uses arbitrary-precision int on the complete valid digit prefix and converts accepted signed values with to_bytes(..., signed=True). Its whole-token model is independent of the HIA limb arithmetic, local helper calls and loop. Cases retain complete input bytes, raw64 base words and complete poisoned output roots. Sixty-four signed literal facts are hardcoded.

Static enumeration of the proposed corpus gives 12,764 rows: 64 literals, 9,180 radix/magnitude/sign/tail/raw-base combinations, 204 lexical cases, 3,072 byte-position cases, 70 capture boundaries, 42 output-shape cases and 132 leading-zero cases. This is a plan, not an executed row count. Literal controls would inspect all eight offsets, giving 512 planned literal observations. Source interpreter offsets provide no native alignment credit.

The 19 proposed controls retain the unsigned observer functions, full-root comparisons, shape/load/store checks, saturation trace, raw aliases, bounded scanner, short-alphabet property space, fuel refusal, limb proof and malformed-source checks. Five signed controls add complete HIA provenance, all-radix signed endpoints, one-sign/NUL behavior, exact three-stage error ordering, and the full fixed C definition. There are 33 semantic mutations and 12 malformed typed sources. Two inherited witnesses change to stay distinguishable under signed narrowing: plus-sign mutation uses +1, and lost sticky overflow uses an overflowing value followed by !. All new mutation witnesses require static review before execution; actual catches remain unqualified.

The typed interpreter derives from approved 62f83a92a418104e354504fdd6a48ee9caddffc3 through one complete preamble replacement for the component and five function names. All seven executable parser/interpreter functions remain byte-identical. Strict signatures, effects, exact acyclic call graph, function-wide SSA checking, readonly/disjoint roots and existing instruction/block fuel remain intact. The original HIA and full interpreter are inert pinned fixture inputs. The controls retain five complete raw JSONL streams and unmodified interpreter counters; intentional fuel and invalid-view refusals mean calls must not be assumed equal to returns.

## Source-only preparation and remaining qualification

Twenty-one data pins plus nine component files form the planned 30-file set. The data pins comprise 18 complete Linux files, the unchanged ordinary compiler-profile lock and two complete inert parent fixtures. This document is a snapshot input. The actual physical modes, functional-read closure and loaded-module set must be measured by a separately reviewed preparation/audit request.

The complete source CLI selects a fresh absolute output outside the source root and sets an output-scoped bytecode prefix before project imports, preserving -B. A proposed command is:

```text
python3 -I -S -B tests/test_linux_kstrtoll_v1.py --output <fresh absolute output outside source root>
```

This command has not been released or run. Root must first review the complete candidate, source/author/interpreter/control inverses, measured preparation inventory and exact audit request. The later audit must retain all actual failures, original full stdout/stderr, before/after bytes and modes, five raw observation streams and full-width integers.

Remaining qualification is explicit: Python syntax/AST and scoped preparation; actual source controls; ordinary object compilation; the original admission gate; complete linked text, ABI and stack checks; and actual host observations. None is replaced by this static candidate. Existing compiler capacity, gate, stack policy, other components and published unsigned results are untouched. Real parameter endpoints, live-pointer access, concurrency, default routing and full Linux acceptance remain open.
