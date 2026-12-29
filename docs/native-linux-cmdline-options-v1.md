# Bounded Linux get_options: ordinary HIA native qualification

## Qualification status

The frozen HIA adapter has completed ordinary host native differential qualification against the unchanged fixed Linux C function, followed by two complete saved replays. This document is the native-stage revision in an independent publication workspace. The earlier SOURCE_ONLY document and its original bytes remain retained in the evidence archive.

| Stage | Actual result |
| --- | --- |
| Strict source author | PASS: correct template, three deliberate wrong templates, 37 malformed-source refusals including 18 typed-parser refusals |
| Independent model | PASS: 5,183 distinct tuples, 27 statically extracted original range rows, 29 literals, 1,530 interval/capacity and 250 low32 projection checks |
| Historical typed-source interpretation | PASS: 5,183 correct-source calls plus 3 wrong-source witnesses; 10,372 source events |
| Four real native builds | PASS: each double-compiles its subject and runs the original admission gate; the correct build is explicitly reused |
| Correct ordinary host HIA calls | 5,388: 5,183 catalog + 144 geometry + 17 reuse + 44 protected calls |
| Deliberate incorrect HIA witness calls | 3, separately compiled and observed |
| Actual HIA / C wrapper / getter calls | 5,391 each |
| Entries into unchanged original C | 4,972, based on admission rather than return value |
| Producer and root saved replays | PASS each: 742 observed inputs, 215 malformed-record refusals, 4 static builds / 4 export paths, 4 execution probes |
| Stack policy | PASS for all four builds: body 9,304, entry-inclusive 9,312, required budget 32,032 <= 65,536 |
| Guest / kernel consumer / default runtime | Not executed or adopted |
| Full Linux acceptance | HOLD |

The source-only publications are commit 728a6c966a2c349ad90fccba72168985b71df5ca (29 source/model files) and commit 84cd3b83ff912693a70d7c60f941473a6ca8a643 (25 C-reference/harness files). Their complete original commit-path reads are retained. The subsequent native and saved-replay jobs are distinct actual executions; earlier source observations are not counted again as native calls.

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

## Semantics first established in source interpretation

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

These table values were first established by the independent model and typed interpretation. The same complete ordinary catalog was subsequently exercised by actual HIA and original-C calls; those machine observations are retained separately.

## Independent catalog and wrong controls

The model selects complete number segments with byte regular expressions and computes their exact Python integer values. It materializes finite mathematical intervals independently of the HIA helper's clamped-count implementation. It explicitly projects each original signed32 counter expression.

The 27 original KUnit rows are statically extracted from the complete pinned source: 20 ordinary range rows and seven overflow/capacity rows. Omitted C array initializers become zero. The fixture is re-derived and compared before use. No original KUnit or random-number generator is run.

The 5,183 distinct cases include original vectors with poisoned roots, raw-nints high-bit projections, all 256 byte values at several parser positions, short delimiter grammars, radix and saturation boundaries, directional difference cases, every shape/quick-path class, ignored suffixes, maximum captures, dense equal ranges, dense count-only lists and equal-range chains followed by a large range.

Model counts are 4,818 admitted cases, 611 of them quick paths, 365 adapter refusals and eight cases with negative final counts. These were the source-stage model classifications. The native ordinary campaign subsequently observed 4,818 original-C entries, the same 611 quick-path cases, 365 refusals and eight negative final counts. Each actual wrapper call is immediately paired with its own getter.

Three complete deliberate wrong templates differ at one pinned source instruction each:

| Variant | Witness | Actual source-only distinction |
|---|---|---|
| range-diff-wrap | -5-2147483647, n 4, 16 poisoned output bytes | Correct fills[-5,-4,-3] and count 3; wrong treats overflowing positive difference as negative, leaves count 0 and only the attempted lower write |
| drop-attempt-write | 5-a, n 4, 16 poisoned output bytes | Correct retains the uncounted 5 write; wrong leaves that slot's poison |
| unsigned-count-guard | 1-2147483646,0,0-0, n 0 | Correct count INT_MAX/cursor 17; wrong count INT_MIN/cursor18 |

The author accepts only the exact correct template and these exact three complete variants. Mixed variants, altered guards, changed parameter bindings, other semantic edits, empty inputs and structural malformations are rejected. contract(raw) accepts only the correct template.

## Historical typed interpretation and retained source evidence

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

## Actual original-C reference

The reference compiles unchanged complete cmdline.c, kstrtox.c and ctype.c together with their retained original headers. It also compiles four byte-exact regions from the complete, retained 92,468-byte vsprintf.c:

| Function | Byte offset | Bytes |
| --- | ---: | ---: |
| simple_strntoull | 2,057 | 610 |
| simple_strtoull | 2,939 | 147 |
| simple_strtoul | 3,383 | 122 |
| simple_strtol | 3,796 | 175 |

The source lock binds each region to the complete parent identity, exact offset, length and SHA256; the host lock also binds the compiled region-file Git identity. The whole vsprintf translation unit is not compiled. Complete original and region bytes are retained, without replacing these algorithms with host implementations.

The actual GCC command uses the locked LP64 profile, unsigned plain char, -fno-strict-overflow and -fwrapv. Checked subtraction remains the original directional overflow operation. The build also uses -nostdinc, -nostdlib, hidden original symbols, explicit function/data sections, garbage collection and no undefined imports. Its real -MD file resolves to exactly 27 retained inputs: wrapper, three whole C originals, five original headers, fourteen shims and four source regions. The resulting library has exactly two dynamic exports:

- reference_linux_get_options_v1(input, input_length, raw_nints, output, output_length)
- reference_linux_cmdline_options_observations_v1()

The wrapper initializes every complete caller-visible output int slot in a separately aligned temporary array. After the original call it copies all those slots back unconditionally, including writes excluded from slot0's final count. The trailing one to three bytes are never copied or changed. This observes complete final roots; neither the wrapper nor the harness claims the original C's per-store machine trace.

At every wrapper entry, a static volatile entry counter resets to zero. It increments immediately before an admitted call of the original function. The getter follows that wrapper immediately, without another HIA or C wrapper entry between them. Shape/capacity and conditional NUL determine entry, not the cursor or count result. Negative/one quick paths, syntax stops, zero counts and negative counts may all enter once. Getter high32 is observed as fixed zero; there is no WARN request counter and no thread-safety claim.

## Actual memory and incorrect-implementation campaign

The 5,183 distinct catalog tuples each run once with real allocated roots. Rotation covers all eight input alignments and all eight output alignments. The additional 144 geometry calls exercise selected cases across an explicit alignment/offset matrix; they are counted separately rather than presented as distinct numeric cases.

Four reuse sequences perform 17 actual calls on continuing allocations with 13 separately observed input-update events. Every next before-image must equal the previous after-image plus the recorded input-root update. Output roots and guards are never reset between those calls. Complete input/output allocations, addresses, offsets, resident extents and accessible guards are saved for both independent HIA and C sides.

The 44 protected tests run in 44 isolated ordinary host fork children. Each child retains its actual PID/wait status, complete empty stdout/stderr, call journal, page/protection events and complete inherited HIA/C text before and after:

| Protected category | Calls | Original-C entries |
| --- | ---: | ---: |
| Resident parsing input and output | 16 | 16 |
| Quick-path input intentionally inaccessible | 8 | 8 |
| Raw shape/capacity no-access refusal | 14 | 0 |
| Empty parsing input no-access refusal | 2 | 0 |
| Missing NUL with output inaccessible | 4 | 0 |
| Total | 44 | 24 |

Each test has four separate three-page mappings, one per HIA/C input/output root. The central page is observed completely before and after; the outer pages are inaccessible guards. The campaign retains 176 central pages and 720,896 observed bytes at each side of the calls. Contents of inaccessible guard pages are not claimed observed. An admitted quick-path probe with an inaccessible input is explicitly an access-order raw-ABI test, not proof of caller ownership for arbitrary inaccessible memory. Every accepted resident view in the ordinary campaign is fully allocated. Declared raw negative-test lengths are saved separately from actual resident bytes.

Support events retain signed mmap fd -1 without normalizing it to u64. Input read-only protection, output access refusal, restoration and munmap order are bound to the observed mappings. All 44 children exited normally with status zero; none loaded a new target library.

The three deliberate wrong templates are the original single-instruction variants. Each has its own two actual compiler outputs, original admission gate, actual library load, one HIA witness call and one correct original-C/getter comparison. Their divergent returns/roots are retained. These three calls are not counted among the 5,388 correct HIA calls.

Aggregate actual observations are 5,391 HIA calls, 5,391 C wrapper calls and 5,391 getter calls, comprising 16,173 actual native entries. The unchanged original C function was entered 4,972 times. The journals contain 32,346 attempt/return records plus 13 observed between-call updates, across 21,512 independent allocation occurrences. The main stream contains 32,095 lines including updates; protected children contribute 264 additional attempt/return lines.

## Static build and saved-replay evidence

Each of the correct and three wrong builds retains identical static dimensions:

| Property | Each build |
| --- | ---: |
| HIA .text | 21,227 bytes |
| HIA ABI metadata | 352 bytes |
| Object | 22,336 bytes |
| Shared library | 34,024 bytes |
| Export body stack | 9,304 bytes |
| Entry-inclusive stack peak | 9,312 bytes |
| Required policy budget | 32,032 bytes |

The original gate remains 3 * (body + 8) + 4096 <= 65,536. It was not replaced by a component-only estimate or relaxed budget. All eight subject compiler streams and four admission-gate compiler streams are retained, with complete objects, libraries, logs and loaded text. The correct build is explicitly reused by the native campaign.

| Actual phase | Durable job | Terminal |
| --- | --- | --- |
| Correct public Make build | 1a2c3456d6a-49c7-194f9 | exit0; complete original streams |
| Public Make native campaign | 1a2c349aca1-49c7-195a0 | exit0; 1,418-byte stdout; empty stderr |
| Producer public Make saved replay | 1a2c34c0190-49c7-195e7 | exit0; 1,544-byte stdout; empty stderr |
| Independent root public Make saved replay | 1a2c34ca7ac-49c7-1960f | exit0; complete original streams |

The complete raw native report is 389,334 bytes, SHA256 eb1dfbb50915274385d47ebc2ac36b47fbe08def8075dd4a7870f90701d5e59a. Producer saved replay is 265,335 bytes, SHA256 f0b1de206a8dd171765c4d0238f71748deabdd607836e3af90f6c043c4991356. Root saved replay is 265,331 bytes, SHA256 198599fa0e440254b26a79b475df811f7109800b211efed88563274c923d85dc.

Both saved replays independently read 742 exact input identities, recompute four original static build proofs and four export paths, reject 215 meaningful malformed records, and exercise four blocked execution probes. They permit exactly four static decoder processes with their paired spawn observations, bound to complete saved text/address/SHA and exact decoder arguments. They perform zero new HIA/C/getter calls, compiler calls, target-library loads or target child processes. Static decoder children are explicitly counted, so the evidence does not claim zero total subprocesses.

The frozen native input closure has 102 files and the native output inventory has 609 artifacts. All source/model/reference/lock/compiler/helper inputs and actual loaded text are retained. Public replay uses original frozen dependencies and cannot silently substitute current-main helpers. The shared baseline remains the explicitly identified e9b input snapshot.

## Preserved failures and unknown data operation

The original process inventory contains 23 durable h jobs with authoritative complete terminals and original stdout/stderr. Two are genuine nonzero attempts:

- Synthetic preflight r1 (1a2c3366e81-49c7-19325) rejected all 215 malformed records, then failed its final label-uniqueness assertion because the negative-quick and one-quick cases shared one label. The only reader change appends the category to that label. Main harness, memory harness and Make remain byte-identical; synthetic r2 is a separate successful process. Neither synthetic run executes the target, compiler, original C, library loader or decoder.
- Producer replay receipt writer r1 (1a2c34ce843-49c7-19619) failed an overbroad metadata comparison that included access time changed by reading. A separate data-only writer compared stable identity/content metadata and succeeded. The actual saved replay itself had already passed and was never repeated for this correction.

One later data-persistence operation has an unavailable terminal:
heptakernel-b6dee9659703-options-root-complete-report-readback-acquisition-r1.
Its original start response and job ID were not obtained before a tool-runtime replacement. The 881,151-byte output exists and is byte-verified, SHA256 ad9e5d30cf5a8df0db73ec521677d675ecd35733350fcf7f206a1e671ad1d128. It contains the root's complete native-report and saved-replay chunk receipts. Its writer status remains UNKNOWN; existence is not substituted for an authoritative terminal, and the writer is not repeated. This does not change the complete terminal records for the actual correct build, native campaign or either saved replay.

The 44 target fork children are separate from those durable process jobs. Raw acquisition payloads preserve complete UTF8 text, large unsigned arguments, signed system-call arguments and original failed responses. Historical source, synthetic and data-only stages are never added to native call totals.

## Evidence retention and public entry points

The independent final publication workspace contains the original 54 source/reference/harness paths plus the new data-only retainer, and eight evidence artifacts. The old source-stage documentation remains preserved under its original identity inside the archive. Runtime input files and source-only publication receipts are unchanged.

The retainer binds the frozen 1,569-file original inventory, all 477 selected JSON documents and 5,684 exact document/JSON-pointer/target associations. Of those, 198 historical aliases point to explicitly retained original payloads; no public-reader live hash search or path rewriting is permitted. Four foreign historical donor files are retained only as immutable parser/provenance data. This does not rerun or transitively qualify the donor module. The unrelated next-module preparation directory and transient transport lock files are outside this package.

The archive reader verifies canonical paths and every complete manifest/object SHA256 and Git blob identity without extraction. Retention itself executes no original verifier/oracle, decoder, compiler, HIA/C/getter, target-library load, mapping, fork or guest. Preflight, final package creation and all-member readback are separately recorded data operations; their counts are not target calls.

The public Make file is tools/linux_cmdline_options_v1.mk. Existing fresh-run interfaces remain:

    make -f tools/linux_cmdline_options_v1.mk check-native-linux-cmdline-options-v1
    make -f tools/linux_cmdline_options_v1.mk build-native-linux-cmdline-options-v1 \
      HIA_CORE_COMPILER=/qualified/core/compiler \
      HIA_DISJOINT_COMPILER_DIR=/qualified/disjoint \
      CMDLINE_OPTIONS_BUILD_OUTPUT=/fresh/build
    make -f tools/linux_cmdline_options_v1.mk native-linux-cmdline-options-v1 \
      HIA_CORE_COMPILER=/qualified/core/compiler \
      HIA_DISJOINT_COMPILER_DIR=/qualified/disjoint \
      CMDLINE_OPTIONS_BUILD_REPORT=/fresh/build/report.json \
      CMDLINE_OPTIONS_OUTPUT=/fresh/native
    make -f tools/linux_cmdline_options_v1.mk verify-native-linux-cmdline-options-v1 \
      CMDLINE_OPTIONS_SAVED_REPORT=/retained/native/report.json \
      CMDLINE_OPTIONS_REPLAY_OUTPUT=/fresh/saved-replay

These are reproducible entry points, not additional executions claimed by this document. Saved replay requires the exact frozen input identities and original report paths. The archival all-member verifier separately checks raw evidence without invoking those entry points.

No kernel command-line consumer, boot path, guest, default runtime adoption, fault recovery, unbounded allocation API or full Linux acceptance is established. The complete-rewrite acceptance state remains HOLD.
