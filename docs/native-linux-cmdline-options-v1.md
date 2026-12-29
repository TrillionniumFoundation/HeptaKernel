# Bounded Linux get_options: source-only HIA rewrite

## Qualification status

This component is SOURCE_ONLY. It implements the ordinary, stable, disjoint owned-buffer adapter described below. The fixed Linux source and original range-test literals were read and retained. No original C function or KUnit test was executed in this stage.

| Work completed | Actual result |
|---|---|
| Strict author and complete-template validation | PASS: one correct template, three deliberate wrong templates, 37 malformed-source refusals, including 18 separately checked typed-parser refusals |
| Independent segment/integer model | PASS: 5,183 distinct catalog tuples; 27 original literal rows; 29 explicit semantic checks; 1,530 closed-interval/capacity checks; 250 raw-nints projection checks |
| Typed Python interpretation of the frozen HIA | PASS: 5,183 correct-source calls and three wrong-source witnesses; 10,372 attempt/return events |
| Actual compiler calls | 0 |
| Actual original-C calls | 0 |
| Actual HIA machine-code calls or subject-library loads | 0 |
| Guest or kernel-command-line integration | Not performed |
| Machine stack measurement | Pending; the unchanged future native stack budget is 65,536 bytes |
| Default runtime adoption | False |
| Full Linux acceptance | HOLD |

The source contains 11 functions, 76 blocks, 304 assignment operations, one byte-store instruction site, and 381 total instructions including terminators. Maximum static call depth is five. Every function-wide SSA definition, block argument, branch edge, internal call, type and effect is checked. The existing 16-operation block limit and 16-physical-word block-parameter limit are retained.

The typed interpreter observes HIA byte loads and stores. It does not claim equivalence between that trace and the original C implementation's individual machine stores. The adapter contract preserves the complete final owned roots, original stopping cursor and signed integer semantics.

## Fixed sources and provenance

Linux repository: gregkh/linux.
Fixed commit: 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

The complete originals are retained under
tests/linux_reference/cmdline_options_v1_locked/. There are 16 original files, including the complete Makefile, cmdline.c, vsprintf.c, kstrtox dependencies, relevant headers, ctype table and cmdline KUnit source. Their complete bytes, SHA256 and Git blob identities are pinned by the source lock.

Primary sources:

- [get_range and get_options](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/cmdline.c)
- [Simple conversion functions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/vsprintf.c)
- [Saturating integer parser](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.c)
- [Checked subtraction](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/overflow.h)
- [Original range-test literals](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/tests/cmdline_kunit.c)
- [Fixed build flags](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)
- [GCC code generation options](https://gcc.gnu.org/onlinedocs/gcc-12.5.0/gcc/Code-Gen-Options.html)
- [GCC signed integer conversions](https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html)
- [GCC checked arithmetic builtins](https://gcc.gnu.org/onlinedocs/gcc/Integer-Overflow-Builtins.html)

The author grammar, typed interpreter framework and six private HIA helpers originate from the published scalar component at HeptaKernel commit 68282f816c68b891d83956f93521f87afaeef173. The complete three donor files are retained as data fixtures. They are not imported or executed as donor modules. The six inherited HIA helpers have only their function namespace renamed; the author verifies every remaining byte. The new option/range/counter logic and independent model are component-specific.

The operator workspace is an independent fixed-input snapshot, not a complete Git checkout. Its 50 baseline helper/data files are bound to HeptaKernel e9b680f0c96466f6cf9bde09fb5b20ea61105da3. They were copied without hard links and verified; the existing scalar workspace was not modified. Those baseline files are preparation inputs, not newly implemented APIs or newly executed qualification.

## ABI

Export:

    native_linux_get_options_v1(captured:readbuf, raw_nints:u64, output:mutbuf) -> u64

Logical parameter codes are [6,1,7]; the call uses five physical machine words and effects 14 (read, write, trap).

Let n = S32(raw_nints & 0xffffffff), where S32 interprets the low 32 bits as signed two's complement. The complete raw u64 is retained in every case and observation; its upper 32 bits do not affect n.

The normal return is the relative stopping offset into the original captured root. It is not an errno and need not identify an invalid character: array exhaustion and range stops may leave it at an unconsumed upper token. Refusal returns (-256) modulo 2**64, namely 18446744073709551360, which does not collide with any normal offset in this bounded interface.

### Shape and admission order

1. Require the complete input view length to be 0..4096 and the complete output view length to be 4..4096. These checks do not access data.
2. For positive n, require n<=floor(output_length/4). The output need not be a multiple of 4.
3. For n<0 or n==1, write exactly four zero bytes to output[0:4] and return0. This path never loads input, so input 0 and input without a NUL are permitted.
4. For n==0 or n>=2, require a first NUL within the input view. A zero-length input or a missing NUL refuses; a missing-NUL scan reads only the bounded input and never accesses output data.
5. Parse only the prefix before the first NUL. Bytes after it remain unchanged and are never loaded by parsing.
6. Publish the final count bit pattern in the first LE32 slot and return the exact cursor.

Every root must be actually owned/resident for its entire declared length. Input must remain stable across passes; output must be exclusive and physically disjoint from input. The interface does not model arbitrary raw pointers, NULL parsing inputs, concurrent mutation, ownership transfer, usercopy or page-fault recovery.

### Output representation and preservation

The output represents int32 slots in little-endian byte order. Slot0 contains the final count bit pattern. A negative final count is retained as its two's-complement 32-bit value.

For n==0, only slot 0 may change. For positive materializing n, actual writes include a nonempty failed option attempt and range values that may later be excluded from the reported count. There is no parse-error rollback. Every untouched slot, unused suffix and trailing 1..3 bytes is preserved.

The HIA does not read output data. This is sufficient because every original read through pint follows an option write of the same lower value, and the adapter carries that exact value in SSA. Final untouched bytes are preserved by issuing no store to them.

## Original numeric and parsing semantics

The magnitude parser uses base 0: a 0x/0X prefix requires a following hexadecimal digit; otherwise a leading 0 selects octal, and other digits select decimal. Neither leading whitespace nor leading plus is accepted. One leading minus is handled separately.

Magnitude overflow saturates to UINT64_MAX and the valid digit prefix is still fully consumed. A minus applies unsigned64 negation to that saturated magnitude before low32 narrowing. Under the selected LP64/GCC profile, the get_range path through unsigned long and signed long has the same final low32 signed value. For example, 18446744073709551616 becomes int -1, while -18446744073709551616 becomes int 1.

An empty option leaves the current value slot alone. A nonempty option with no digits writes 0. A leading minus without digits is consumed. A following comma is consumed; a range separator is initially left unconsumed.

get_range then skips exactly that separator and parses the upper endpoint without requesting an end pointer. The main cursor remains at the upper token's start. The upper token is normally handled by the next outer option iteration.

Let L and U be the signed32 endpoints. The range return is the exact U-L when representable, otherwise -1 for descending overflow or INT_MAX for ascending overflow. The range writer materializes [L,U), limited by the remaining array capacity. The upper value itself is left for the next option iteration.

This order also covers malformed upper strings. For -5-, the upper lookahead produces 0, five negative values are materialized, and the next iteration stops at NUL. For -5-a, the next nonempty failed attempt additionally writes an uncounted0.

## Integer and memory argument

### Saturating number helper

Radix detection and complete digit-end scanning are inherited byte-for-byte from the qualified scalar source namespace. The separate value pass uses UINT64_MAX/base and UINT64_MAX%base thresholds for bases 8, 10 and 16. It returns saturation as soon as the exact next multiply/add would exceed u64. The end position was already found independently, so saturation does not shorten cursor consumption.

The number helper packs low32 value bits, an end offset in bits 32..47 and a found flag at bit 48. Offsets are at most 4095, so these fields cannot overlap. The option helper replaces the high flag by status 0..3; extracting the cursor uses an explicit 16-bit mask.

### Directional checked subtraction

The signed32 order of a low32 pattern x is represented by
B(x)=(x+2**31)&0xffffffff. This is the mathematical signed value plus2**31.

For U>=L, B(U)-B(L) is an exact nonnegative u64 difference in 0..2**32-1. Clamp it to INT_MAX only if needed. For U<L, the reverse magnitude is exact; magnitudes above 2**31 become -1, otherwise its low32 unsigned negation represents the exact negative result. This reproduces checked subtraction independently of ordinary signed wrap.

### Range writes

In this adapter, a materializing call has at most 1024 int slots. Every entered option has1<=i<n, so the remaining range capacity is at most 1023.

For a nonnegative mathematical difference D, the original difference result is min(D,INT_MAX). Consequently,
min(remaining,min(D,INT_MAX)) equals min(remaining,D) in this bounded domain. The HIA uses this equality to choose a finite range-write count without reading the mutable output or iterating an enormous count-only range.

Each emitted value is L+j with j smaller than the mathematical difference. It never steps above the signed upper endpoint. The explicit low32 increment handles the ordinary -1-to-0 representation transition. The only negative range results leave the range-write loop immediately, just as the original descending range does.

### Counter and stopping guard

All original ordinary int expressions are reproduced modulo 2**32: range_nums-1, i plus that value, i++, INT_MAX-i and the final i-1.

After rejecting negative range results, range_nums is nonnegative. The guard compares it with the signed32 threshold S32(INT_MAX-i). If that threshold is negative, the guard is always true; otherwise an unsigned comparison of the low32 nonnegative values is sufficient. An unsigned-only comparison against the threshold bits would be wrong.

In count-only mode the selected output slot is always0, even when i becomes negative. That negative counter is never converted into a buffer offset. In materializing mode i stays within the admitted capacity.

### Termination and bounds

A nonterminating outer iteration always advances the input cursor. Equal ranges may leave i unchanged, so i alone is not a termination bound. The NUL limit bounds option attempts; each upper number is parsed at most once as lookahead and once as an ordinary option. Every range fill is limited by remaining output capacity.

The maximum possible output index and total store events are separate quantities. Dense 0-0-... chains can repeatedly write one slot before a final large range fills remaining slots. Count-only 1,1,... writes temporary slot 0 values before the final count.

Conservative source bounds are 20*4096+32 input loads and 4*(4096+1024+1) byte-store events. The maximum output store index is 4095. The typed interpreter enforces these bounds, complete LE32 store groups, final slot 0 publication, no ignored-suffix loads and every actual buffer access.

## Critical observed source-only cases

Inputs below have a resident NUL appended. Values are signed interpretations of the final LE32 words; other caller bytes are preserved.

| Input | n | Required result |
|---|---:|---|
| 1-2147483646 | 0 | Count 2147483646, cursor 12 |
| 1-2147483646,0 | 0 | Count 2147483647, cursor 14 |
| 1-2147483646,0,0 | 0 | Count -2147483648, cursor 16 |
| 1-2147483646,0,0-0 | 0 | Count 2147483647, cursor 17, unconsumed upper 0 |
| 1-2147483646,0,0-1,9 | 0 | Count 2147483647, cursor 17, unconsumed upper 1 |
| 7--9 | 16 | Prefix [0,7], cursor 2 |
| 5-a | 16 | Prefix [0,5], cursor 2 |
| -5-a | 16 | Prefix [5,-5,-4,-3,-2,-1,0], cursor 3; last 0 is uncounted |
| 1-100 | 4 | Prefix [3,1,2,3], cursor 2 at upper 100 |
| 1,5-100,7 | 4 | Prefix [3,1,5,6], cursor 4 at upper 100 |

These results are from the independent model and actual typed interpretation, not an actual C or native invocation.

## Independent catalog and wrong controls

The model selects complete number segments with byte regular expressions and computes their exact Python integer values. It materializes finite mathematical intervals independently of the HIA helper's clamped-count implementation. It explicitly projects each original signed32 counter expression.

The 27 original KUnit rows are statically extracted from the complete pinned source: 20 ordinary range rows and seven overflow/capacity rows. Omitted C array initializers become zero. The fixture is re-derived and compared before use. No original KUnit or random-number generator is run.

The 5,183 distinct cases include original vectors with poisoned roots, raw-nints high-bit projections, all 256 byte values at several parser positions, short delimiter grammars, radix and saturation boundaries, directional difference cases, every shape/quick-path class, ignored suffixes, maximum captures, dense equal ranges, dense count-only lists and equal-range chains followed by a large range.

Model counts are 4,818 admitted cases, 611 of them quick paths, 365 adapter refusals and eight cases with negative final counts. These are expected model classifications, not observed original-C entry counters.

Three complete deliberate wrong templates differ at one pinned source instruction each:

| Variant | Witness | Actual source-only distinction |
|---|---|---|
| range-diff-wrap | -5-2147483647, n 4, 16 poisoned output bytes | Correct fills[-5,-4,-3] and count 3; wrong treats overflowing positive difference as negative, leaves count 0 and only the attempted lower write |
| drop-attempt-write | 5-a, n 4, 16 poisoned output bytes | Correct retains the uncounted 5 write; wrong leaves that slot's poison |
| unsigned-count-guard | 1-2147483646,0,0-0, n 0 | Correct count INT_MAX/cursor 17; wrong count INT_MIN/cursor18 |

The author accepts only the exact correct template and these exact three complete variants. Mixed variants, altered guards, changed parameter bindings, other semantic edits, empty inputs and structural malformations are rejected. contract(raw) accepts only the correct template.

## Actual typed interpretation and retained evidence

Actual pure interpretation completed 5,186 calls with 28 frozen input files, 10,372 attempt/return events and complete captured/output bytes. Every final root and return matched the independent oracle for the correct source, and each wrong template matched its specified divergent witness.

Actual maxima across ordinary source calls:

| Quantity | Observed maximum |
|---|---:|
| Interpreted instructions | 1,071,726 |
| Call depth | 5 |
| Readonly input loads | 30,709 |
| Byte-store events | 12,264 |
| Output store offset | 4095 |

A separate data-only review of the saved journal retains the maximizing case IDs and dense-list witnesses. The longest count-only list performs 8,196 byte-store events while its maximum output store offset is only 3. The dense equal-range chain followed by a capacity-filling range performs 12,264 events and reaches offset 4095. These are distinct from the complete output root length.

The interpreter's finite step limit is 2,000,000 per call. The largest actual path is recorded rather than inferred from output length. This is an interpreter bound, not a machine stack or performance measurement.

Principal actual pure jobs:

| Phase | Job | Terminal |
|---|---|---|
| Independent snapshot preparation | 1a2c2fbdd41-49c7-18b8b | exit0; complete 642-byte stdout; empty stderr |
| Author write and strict source checks | 1a2c3035c85-49c7-18c7b | exit0; complete 2550-byte stdout; empty stderr |
| Independent model and vector extraction | 1a2c305ed30-49c7-18cd0 | exit0; complete 1554-byte stdout; empty stderr |
| Typed HIA interpretation | 1a2c308893b-49c7-18d27 | exit0; complete 1158-byte stdout; empty stderr |

Operator-retained reports include workspace-r1.json, author-source-r1.json, cases-selfcheck-r1.json and source-eval-r1/report.json. The source-eval journal and event stream are gzip files, 1,225,062 and 314,486 bytes respectively. Original request/start/status/full-stream receipts are retained in the component work area; the snapshot receipt distinguishes a source snapshot from a Git checkout. Two in-memory construction errors were retained as preparation history; neither started a compiler, native call or host target process, and no generated target file was written by those failed in-memory attempts.

Source-only report SHA256:
00d0d75d934ce4aa39045fd206743369c617508b2dd0eecd1cf7414b4eea9540.

Source-call journal SHA256:
449ecd58f36a1e6e2a38f52907b0f8e0db352916e386c47fb9a1b216d740c975.

Source-event stream SHA256:
0470ddd507fe928bf9dc9d62a908f9df3cfd45f02c7fe363a6a3256bfa49c9e3.

## Reproducing the source checks

Use fresh report/output paths. These commands interpret or validate source data and do not compile or load the target:

    python3 -B tools/author_linux_cmdline_options_v1.py --check --report /new/path/author.json
    python3 -B tests/linux_cmdline_options_v1_cases.py --report /new/path/model.json
    python3 -B tests/linux_cmdline_options_v1_source_eval.py --output /new/path/source-eval

All pinned originals, donor fixtures, compiler-source records and original literal-vector data must be present. The source interpreter blocks subprocess, process replacement, fork, network connection and ctypes target loading/calls. It does not invoke a saved native reader or qualify machine code.

## Requirements for a future C/native stage

No such stage has run here. A future reference must use the complete unchanged cmdline.c and dependencies, plus the exact declared four vsprintf regions: simple_strntoull, simple_strtoull, simple_strtoul and simple_strtol. The full vsprintf.c remains retained and bound; the reference must distinguish selected-region compilation from whole-file compilation.

The fixed Makefile uses -fno-strict-overflow. The reference must explicitly pin the LP64/GCC signed-conversion profile and use -fno-strict-overflow and -fwrapv, retaining the actual compiler identity, complete arguments, resolved dependency file and exact symbol/import observations. Ordinary signed wrap does not replace checked subtraction's directional clamp.

The future wrapper must expose every final visible int slot, including uncounted writes and error-attempt zeros. If alignment requires a temporary array, initialize its complete visible slots from the caller output and copy them back unconditionally after the original call. Document the temporary's observation scope. Do not copy only the number of entries claimed by slot 0.

Original entry observations must be based on shape and conditional-NUL admission. Negative/one quick paths, syntax stops, count 0 and negative counts all enter the original function once when admitted. Any observation getter must be paired immediately with its wrapper, and a fixed zero high word must not be described as a WARN counter.

Native compilation, machine stack validation, guarded allocations, protected mappings, actual C/HIA execution, saved replay, portable native retention and publication remain separate work requiring their own actual evidence. This component does not expand the current scalar API's scope or resume any stopped branch.
