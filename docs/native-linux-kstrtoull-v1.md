# Bounded Linux kstrtoull HIA source candidate

## Status and current gap

This is an **unexecuted source candidate**. It has no source-test, compiler, decoder, gate, library-load, native-call, guest or default-runtime qualification.

The inspected c4d598b4fbd3d717a750f361c226e70dcfe7ee7a tree has 534 top-level HIA source entries. Its src/kernel.hepta accepts a fixed 32-byte binary operation request and implements a bounded page allocator. It does not provide the Linux kstrtoull text interface. The current source/test/author inventory and coverage mapping contain no kstrtox implementation; a read-only repository code query for kstrtoull returned zero indexed matches. This identifies the missing named interface without claiming that every differently named parser was audited.

A reusable numeric parser supplies a prerequisite for later sysfs, module-parameter and other text-value endpoints. This candidate adds only value conversion. It adds no endpoint, syscall, device, namespace or runtime route. The existing 17 full gates, 422 syscall rows, 347 source-family statuses and completeness flags stay unchanged. The current family inventory has no lib row; another family must not be relabeled to claim this work.

## Exact ABI and supported domain

Export: native_linux_kstrtoull_v1(captured:readbuf, raw_base:u64, output:mutbuf) -> u64.

The existing Disjoint profile is retained: parameter codes [6,1,7], five flattened words, result code 1, effect mask 14 (read/write/trap), metadata contract 1, one export and zero imports. One ABI record would occupy 352 bytes. Each private helper uses at most four flattened words. There is no allocation or retained view.

Input and output must be stable resident byte views; the mutable output must be disjoint from all live input arguments. This is a caller contract, not runtime pointer validation, physical-fault recovery or concurrent ownership.

Admission order is: exact eight-byte output; input length 1..4096; raw_base reduced modulo 2^32 and at most 16; first NUL within the complete captured view; then Linux parsing. Shape, unsupported base and missing-NUL failures return full-u64 -EINVAL with both complete roots preserved.

The 4096-byte cap and bounded NUL admission belong to this wrapper. Linux C instead requires an accessible NUL-terminated string. No equivalence is claimed outside the wrapper's explicit domain. Its preliminary scan can read bytes before the first NUL that the C digit loop would not reach after a lexical error. The candidate does not claim identical C read order. After admission it never loads bytes after that NUL.

Only success writes all eight little-endian result bytes and returns zero. High-bit numeric results remain output data. Eight byte stores do not form a hardware-atomic transaction.

## Pinned Linux behavior

The fixed source is gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, lib/kstrtox.c, complete blob bac1c057e1b0daade671176d252c0e4a1ae73c89. Eighteen complete selected Linux files are locked: implementation and upstream tests, public/private conversion headers, ctype table/macros, argument macros, checked-overflow definitions, type widths and errno headers. These are complete selected semantic files, not a preprocessed whole-Linux include closure.

One leading plus is accepted; a minus, leading whitespace and a second sign are rejected. Base zero selects hex only when 0x or 0X has a following hex digit; otherwise a leading zero selects octal and other input selects decimal. Explicit base 16 strips a 0x prefix even without a following digit, after which no-digit admission rejects it.

Normalized bases 0..16 are included. Base 1 intentionally preserves the pinned implementation's nonempty all-zero digit strings, including optional plus and one trailing newline. Other digits fail. Bases above 16 are outside the supported contract and are refused before input loads.

Overflow is sticky and checked before no-digit or trailing-character errors. The pinned private accumulator saturates to ULLONG_MAX. Thus 18446744073709551616! returns ERANGE while 18446744073709551615! returns EINVAL. Exactly one trailing newline is allowed before the first NUL. CRLF, extra newlines and other suffixes fail. Bytes after the first NUL are ignored.

## Implementation and independent model

The candidate has five functions, 48 blocks and 217 instructions. All definition names are unique across each complete function. Static text inspection is not compiler acceptance.

For value = hi * 2^32 + lo and radix b <= 16, multiplication overflow is exactly:
hi * b + ((lo * b) >> 32) > 2^32 - 1.
That intermediate is at most 2^36 - 1, so it fits u64. If multiplication fits, digit-addition overflow is exactly wrapped_sum < product. Either overflow sets value to ULLONG_MAX and the sticky flag to one. Later valid digits preserve that state until ERANGE. The digit helper admits ASCII 0..9/a..f only. Radix selection returns a private packed (first_digit_index << 8) | base; it adds no public result.

The independent Python reference imports neither author nor HIA. It converts the complete valid digit prefix using arbitrary-precision int and applies the Linux error order, independently of the HIA limb arithmetic and loop. Raw cases retain complete input bytes, raw64 base words and poisoned complete output roots. Thirty-six literal facts are hardcoded, including MAX, MAX+1, base 1, incomplete hex, overflow before junk, and first-NUL behavior. Corpus totals are not claimed before execution.

The proposed 14 controls cover full corpus roots, literals at offsets 0..7, private saturation traces, all radix/base aliases, early refusal with zero loads, NUL load bounds, a short-alphabet cross product, maximum captures/fuel, 23 explicit semantic mutants, independent limb identities, 12 malformed typed sources and raw-carrier refusals. Interpreter offsets are not native alignment credit.

The typed interpreter derives from published 942f37cf93f4536049bc220722d349343e1b5dab through 14 complete recorded replacements. Its full parent is a pinned .py.txt input. It retains strict signatures, effects, exact acyclic call graph, function-wide SSA checking and bounded instruction/block fuel. Readonly byte loads and full-width unsigned casts are added; the execution routine records loads, stores and optional digit states and imports no oracle or author.

## Source-only preparation and remaining qualification

Twenty data pins plus nine component files form the planned 29-file set. This document is a snapshot input. The actual functional-read and loaded-module sets must be measured, not inferred from physical inventory. The source CLI selects a fresh output outside the source root and sets an output-scoped bytecode prefix before project imports, preserving -B.

Proposed future command (not executed or released):

```text
python3 -I -S -B tests/test_linux_kstrtoull_v1.py --output <fresh absolute output outside source root>
```

Root must first review the entire source package, full interpreter inverse and exact bounded preparation/audit requests. Preparation must preserve complete bytes/modes; the source audit must reject machine operations and retain all actual failures, complete process streams, before/after source identities and original full-width JSONL observations.

Only separately reviewed ordinary object compilation, original admission, complete text/ABI/stack checks and actual host observations could qualify machine behavior. Existing compiler/gate/stack policies and time components are untouched. Real parameter endpoints, pointer acquisition, concurrency, default routing and full Linux acceptance remain open.
