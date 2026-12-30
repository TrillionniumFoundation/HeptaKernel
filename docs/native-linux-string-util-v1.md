# Bounded HIA Linux string utilities v1

## Completed independent replay and retained evidence

The following completion record is added only in the separate evidence stage. The historical source-stage record below was frozen for commit 98776faa1fb29dcd3c721ca5412d4dde4eacd57b before the independent saved replay finished; its original file remains preserved unchanged.

The sole independent public saved replay finished successfully: job 1a2c3fac974-49c7-1ad22, exit 0, complete stdout 1,646 bytes and empty stderr. Its original report has 307,500 bytes and SHA-256 9e0792c6d2a5b585a5ce8ff1562c7a6164024db39be012cc0ec123993cd42608. It bound all 898 complete read inputs, recomputed four builds and 16 export paths, rejected 494 malformed records, and observed four blocked execution probes. Four actual static decoder subprocesses and four paired posix-spawn records are explicit. New target, C wrapper, getter, compiler, target-library load and protected-target-child counts were all zero. No additional producer replay was run.

The retained native report is the original 456,838-byte file, SHA-256 78428669837bcc8faa54396c099ea65f6d8456054cc6da131501abd4f35c4a90. Its 84 input identities and 784 artifacts remain unchanged. There were 4,174 correct HIA calls and three incorrect-variant calls; HIA, C wrapper and getter counts were each 4,177. The original C entry counter was 3,906. The 25,062 attempt/return events are separate from six caller updates. The getter upper word is fixed zero and is not a WARN counter.

The standalone tools/retain_linux_string_util_v1_evidence.py binds completed observations and original bytes. It preserves R1's failed first subject compilation, six actual diagnostic compiler calls, the exact eight-file R2 revision, and the original completed R2 phases. It imports no project module and repeats no interpreter, oracle, proof, decoder, compiler or target. A preflight freezes an exact input/identity plan; packaging requires the reviewed plan SHA-256.

Original files keep their absolute paths as logical labels. Full equal payloads are stored once without changing any observation or integer lexeme. Process observations use lossless gzip with mtime zero from the first public package. The original XZ stream is divided into consecutive parts of at most 5 MiB, each with full length, SHA-256 and Git identity. The archive reader reads every member without extraction or execution. The final validation README and summary record actual packaging results when produced; this prose does not predeclare those checks successful.

Default production adoption remains false and full Linux kernel acceptance remains HOLD. Ordinary host qualification does not establish kernel integration or guest execution.

## Historical source-stage qualification record


This component implements skip_spaces, strim, sysfs_streq and strreplace in
[src/linux_string_util_v1.hepta](../src/linux_string_util_v1.hepta), tied to complete
Linux originals at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

Source revision R2 separates the left and right sysfs newline blocks so each
readbuf block parameter retains one fixed entry-view origin. The public ABI
remains v1. R1 source-interpreter and synthetic-harness results below remain historical
R1 evidence. R2 now has actual author, source-reference, source-interpreter,
synthetic-harness, formal build and native differential results. Independent
public saved replay and the complete evidence archive remain subsequent gates;
this source publication does not claim those gates have completed.
Full Linux acceptance remains HOLD.

## ABI and admission

| Export | Logical kinds | Physical words | Effects | Result |
| --- | --- | ---: | ---: | --- |
| native_linux_skip_spaces_v1 | readbuf [6] | 2 | 10 | First nonspace or original NUL offset |
| native_linux_strim_v1 | mutbuf [7] | 2 | 14 | Leading offset after trimming |
| native_linux_sysfs_streq_v1 | readbuf, readbuf [6,6] | 4 | 10 | Zero or one |
| native_linux_strreplace_v1 | mutbuf, u64, u64 [7,1,1] | 4 | 14 | Zero, representing the original pointer |

Effects 10 are read/trap; 14 are read/write/trap. The complete
[ABI](../compatibility/native-linux-string-util-v1-abi.json) checks every original
full u64 view length against 1..4096 and requires an in-view first NUL.
sysfs_streq checks both shapes before any data access, then scans left followed
by right. Shape refusal returns u64(-256), exactly 18446744073709551360, without a
load or store. Missing NUL returns the same refusal without stores.

Read-only roots remain stable; mutable roots are exclusively owned; sysfs roots
are disjoint. Original NUL suffixes and enclosing bytes outside admitted writes
remain unchanged. Bounded admission requires a NUL even where unbounded C might
incidentally return before encountering one.

## Exact Linux semantics

The fixed ctype table classifies bytes 9, 10, 11, 12, 13, 32 and 160 as whitespace.
Byte 0x85 is not whitespace. Classification uses unsigned bytes, independently of
host locale or Unicode rules.

skip_spaces returns the first nonspace position or the original first NUL,
preserving the whole root.

strim performs zero stores for an empty string. Every nonempty string receives
exactly one zero store at the exclusive end after trimming trailing whitespace.
It then returns the leading-space offset and does not move bytes. With no trailing
whitespace it still stores at the existing NUL. With all whitespace it stores at
offset zero and returns zero; other original whitespace remains in the suffix.

Original C strim forms s - 1 on the all-whitespace path. The frozen reference
passes s after one retained prefix byte within the same char[4097] array object. A nearby allocation or an integer-wrapping flag does not supply that
pointer domain. HIA checks end > 0 before subtraction and uses nonnegative offsets.

For first-NUL prefixes A and B, sysfs_streq accepts exactly A == B, A == B + LF,
or B == A + LF. This is symmetric and not transitive: x relates to x-LF, and x-LF
to x-LF-LF, but x does not relate to x-LF-LF. CR, general whitespace and multiple
extra LFs are not stripped. Both roots are unchanged.

strreplace projects each raw u64 selector to its low eight bits and stores at
every matching original position before the original NUL. Same-byte replacement
still stores. Old byte zero never matches. New byte zero does not stop later
original positions: 61 62 61 00 becomes 00 62 00 00 for old 0x61/new zero. Return
zero represents the original pointer, not a count or terminal cursor.

## Source binding

The complete R2 source contains nine functions, 59 blocks and 215 instructions,
including stores and terminators. Calls are acyclic with depth at most three.
The author accepts only the complete correct template and three explicit wrong
templates; the ABI additionally requires the correct one. Types, effects, local
operands, unique definitions, edges, calls and reachability are checked.

The frozen donor operands, parameters, validate and generate bodies remain
unchanged. parse_structure adds one mandatory verify_view_origins call after
its existing reachability check; the complete parser region is therefore no
longer described as byte-identical to the donor. Each entry view has a distinct
origin. A finite worklist propagates origins through actual jump/branch arguments
and rejects any block view formal receiving different origins, including loop
backedges. This dialect has no view-valued expressions. This rule addresses the
confirmed origin join; the original compiler loan analysis remains required.

The 26 original malformed controls are retained, with one added complete-R1
origin-join counterexample. Its full 13,656-byte SHA256 is checked before direct
typed parsing, and rejection must specifically name the newline_source origin
conflict. The R2-only block is removed, so unreachable-code rejection cannot
mask that check. The new suite actually rejected all 27 malformed sources,
including 21 direct typed-parser rejections, with the dedicated origin error
confirmed in its new report.
Five private helpers retain their declared namespace/name/read-only-type
transformations. Complete originals, exact regions and framework donors remain
locked.

| Export | Instruction budget | Conservative ABI bound | Load budget | Store budget |
| --- | ---: | ---: | ---: | ---: |
| skip_spaces | 200,000 | 184,832 | 8,192 | 0 |
| strim | 350,000 | 328,704 | 12,288 | 1 |
| sysfs_streq | 200,000 | 164,352 | 16,384 | 0 |
| strreplace | 150,000 | 131,584 | 8,192 | 4,095 |

These interpreter limits do not measure machine stack. Existing options/helpers
limits and the 65,536-byte native stack policy are unchanged.

## Independent models and historical R1 source execution

[Independent models](../tests/linux_string_util_v1_cases.py) import no HIA parser,
compiler or native target. They use immutable NUL prefixes, ctype-table stripping,
equality/concatenation and replacement positions selected before writes.
Literal checks cover emptiness, all whitespace, 0xa0/0x85, repeated LFs, same-byte
writes and replacement by zero.

The complete ctype-parent JSON is retained unchanged. Only its original 256-entry
ctype table is used; its unrelated command-line KUnit vectors contribute zero new
tests or executions.

[The evaluator](../tests/linux_string_util_v1_source_eval.py) preserves the
4,512-byte parent instruction core. One-view entries receive one actual Python
bytearray; sysfs receives two. Full u64 selectors remain distinct from low-byte
projections. Every load retains its root tag, little-endian 16-bit index and byte.
Every store retains before/after bytes, instruction number and preceding-load
ordinal. Ordered replay reconstructs the complete actual post-call roots.

The following counts and maxima belong to the completed R1 source run only.

| R1 actual observation | Count |
| --- | ---: |
| Ordinary correct source calls | 3,822 |
| Correct calls preserving the same allocations | 21 |
| Separately executed wrong-source witnesses | 3 |
| Total completed source calls | 3,846 |
| Attempt/return records | 7,692 |
| Separate caller-update events | 6 |
| All event records | 7,698 |
| Unique lossless compressed load traces | 2,723 |
| Compressed trace bytes | 394,001 |
| Frozen unchanged inputs | 16 |

Six reuse sequences retain root identities across repeated trimming, inserted-NUL
replacement and caller restoration, refusal/recovery, offset views, dual-root
updates and the nontransitive sysfs relation. Caller updates alter only named
roots and never resize or replace allocations.

| Export | Observed maximum instructions | Loads | Stores | Call depth |
| --- | ---: | ---: | ---: | ---: |
| skip_spaces | 143,354 | 8,191 | 0 | 3 |
| strim | 143,363 | 8,191 | 1 | 3 |
| sysfs_streq | 118,807 | 16,382 | 0 | 2 |
| strreplace | 81,930 | 8,191 | 4,095 | 2 |

Cases cover all 256 classification/selector bytes, full u64 selector projections
and lengths, in/out-of-view NULs, lengths through 4096, alignments and complete
enclosing canaries. Wrong variants trim at the old NUL, use the new selector for
matching, or accept a non-LF sysfs suffix; each produced its exact distinct result.

Actual job 1a2c3911ace-49c7-19f18 exited zero, with complete 854-byte stdout and
empty stderr. Its report is 23,259 bytes, SHA256
6f51170ee62d014f6a95db7b81df5528bac4e9dc42882d414338f2fa9258f08d.
The complete call journal is 1,271,709 bytes, SHA256
ebb36ea24455eb31d2d3fc445160ddb5a6c6a1c7f1816ba2914faa98a5af476a.
The event journal is 1,219,741 bytes, SHA256
be2a9dc373aab8079b9556c3c6cf7fc5ffa590456b650b09860dcb7cd03b591c.

Compiler, native HIA, original-C, target-library and guest calls were zero in
that historical R1 source-interpreter process.
Model original_entries fields predict reference entry; they do not count executed C.

## Confirmed R1 failure and R2 repair

The first formal R1 correct build failed on its first disjoint subject compile,
exit 2 with empty stdout/stderr. No target call or core admission gate ran.
Six later diagnostic compiler invocations isolated sysfs_streq: the independent
skip_spaces, strim and strreplace dependency closures compiled, while sysfs alone
failed. Separating its left newline block then compiled both the isolated sysfs
unit and the complete nine-function source. Diagnostics made zero target/library
calls and do not establish a complete proof or native qualification.

The qualified frontend loan_transfer checks whether an incoming view origin
equals the saved BLOCKORIGIN; a mismatch fails with code 62. R1 joined the two
entry roots at newline_source. R2 sends the left edge to left_newline with the
same four assignments and branch. The original right block and v38 comparison,
the other eight functions, and all three wrong-variant edits remain unchanged.
The source becomes 13,932 bytes, SHA256
19504ee6031353d852ce9a19bd5d67312a1ba42d745911ab50bf322b3d28adff.
The five additional static instructions are four assignments plus one branch;
the executed left-tail path still performs exactly the old operations. The
source budgets and 65,536-byte native stack limit above are unchanged.

The author regression reconstructs the complete original R1 source and requires
`View origin conflict: native_linux_sysfs_streq_v1/newline/newline_source` from
the typed parser itself. The independent string-util-v2/repo is a fixed-input
snapshot, not a Git clone. R1 files and reports retain their original identities.

Eight logical files change: HIA, author, ABI source/count binding, source-lock
parser-derivation statement, host-lock source-lock identity, checker host-lock
hash, main harness host-lock/checker hashes, and this documentation. C compile
inputs/flags, cases, evaluator, memory module, saved reader and Make are unchanged.
The two harness/checker hash updates rebind identities without changing gates.

The actual R2 source run retained the author regression, all four templates,
3,822 ordinary + 21 reuse + 3 wrong source calls, six updates and full roots/traces.
The source-reference checker and original synthetic preflight also passed.
Independent root and peer reviews covered the full eight-file delta and the
source-lock, host-lock, checker and main-harness identity chain before these runs.
The later actual native campaign bound all thirteen C dependency members and
five dynamic exports, including empty readonly strim and all-whitespace boundary
cases. Its observations remain separate from the synthetic record tests.

## Actual R2 source and build results

All four pure phases used fresh output paths beneath the independent
string-util-v2 work root and exited zero with complete stdout and empty stderr.

| Actual phase | Result | Report SHA256 |
| --- | --- | --- |
| Author check | Four templates; 27 malformed rejections, including 21 typed rejections | 5c0eaeaa0edecfa1d7259d271b28c7de7089e222edce79786fdd5d9ff1479093 |
| Original-C source reference check | Five complete originals, five exact regions and thirteen planned compile inputs | 6340e757ca351cb688ddaee46c10736a0f984ad8e3046147ca7e34fadcfd92f7 |
| Source interpreter | 3,846 completed calls; 7,698 events including six updates | 94d32f48e918ee1251734d9c60d06d09ac512a44d2b2cdca5ac461063999a6b5 |
| Synthetic harness | 3,822 ordinary, 264 geometry, 21 reuse and 67 protected specifications; 494 rejected corruptions | f4737963097f206220353f1df6abf306ae66a73f159565197fbc0d9b327e8f64 |

The exact 13,656-byte R1 regression was rejected with
"View origin conflict: native_linux_sysfs_streq_v1/newline/newline_source".
Its source hash is 62e2aac3729b2431419ee47d8816935e88ea0c25da5266c19f067d2d4a3a2f7d.
The new 16-input source closure and 84-input native-harness closure were bound
and unchanged before/after their respective runs. All 50 fixed baseline files,
thirteen C compile inputs and C flags retain their previous bytes.

The R2 source run retained 2,723 lossless load-trace files totaling 394,001
compressed bytes. The four observed instruction/load/store maxima equal the
historical R1 table above. R2 source-calls.jsonl.gz is 1,271,882 bytes with SHA256
0e0c880f748e2b2d8ab433d43ee637061d497ae6b9cf1de7c5a83b7adc7e1e65;
source-events.jsonl.gz is 1,219,949 bytes with SHA256
67eacba5b66c7b938015c735b7154990128c18703c062ae47b3631286c698efd.
These are actual Python HIA-source interpretations, not native target calls.

The synthetic campaign reused the original driver with only its ROOT path
changed. It made zero compiler, target, C, decoder, mapping or child-process
calls. Its protected-process and address records are explicitly synthetic
reader fixtures. Existing UUID ELF bytes were parsed as data without loading
that target. The 494 corruptions exercise saved-record rejection behavior;
they do not replace public replay over actual native observations.

After those checks, the formal correct build completed with two identical
subject compiler outputs and one core admission-gate compile. The complete
14,216-byte subject object has SHA256
f438eaeb8433000dcc09c15dafbe968c0d22cf856f0a8cf81e9c05ace41106be,
with 12,006 text bytes and 1,312 metadata bytes. The original prelink gate
returned code zero. No subject function call or subject-library load occurred
in that build phase.

| Correct export | Reported body bytes | Required stack bytes |
| --- | ---: | ---: |
| native_linux_skip_spaces_v1 | 2,744 | 12,352 |
| native_linux_strim_v1 | 3,112 | 13,456 |
| native_linux_strreplace_v1 | 2,488 | 11,584 |
| native_linux_sysfs_streq_v1 | 3,048 | 13,264 |

All four paths satisfy the unchanged 65,536-byte stack policy. The actual
build-r1/report.json is 8,451 bytes with SHA256
c2733e292b2314d0f3542837fa0756c7a84766b75dd8d61224f033feb30981f8.
The build process 1a2c3f6c621-49c7-1ac7a exited zero with complete 665-byte
stdout and empty stderr.

## Actual native campaign; independent replay and archive follow separately

The sole native campaign, process 1a2c3f8bbe1-49c7-1acd4, exited zero with
complete 1,544-byte stdout and empty stderr. It reused that correct build and
retained all three wrong builds, for four builds and sixteen static export paths.
Its original C compiler dependency file contained precisely thirteen members.

The campaign performed 4,174 correct and three wrong HIA calls. HIA, C wrapper
and immediately following observation-getter calls each total 4,177; 3,906
original algorithms were entered after bounded admission. It retained 25,062
attempt/return events and six separate caller-update events. The correct schedule
was 3,822 ordinary, 264 geometry, 21 same-allocation reuse and 67 protected calls.
All incorrect witnesses produced their specified differences. The fixed-zero
observation upper word is not a warning counter.

The exact native-r1/report.json is 456838 bytes with SHA256
78428669837bcc8faa54396c099ea65f6d8456054cc6da131501abd4f35c4a90. Its immutable records, complete roots/guards, loaded
machine bytes, child receipts, actual compile dependencies and original process
streams must accompany the evidence archive. A separate independent public
saved replay is required to validate those saved observations. This source
publication does not claim that later replay or the complete archive has shipped.
No additional producer replay or repeated native campaign is included here.

This document is staged in source-publication-r1/repo. The validated v2 source
snapshot and its preparation-time document remain unchanged. Only the staged
document adds these later actual results; the other seven published files are
byte-for-byte copies of the validated R2 files.

## Reproduction

Use Python assertions and fresh output directories, from the repository root:

~~~sh
python3 tools/author_linux_string_util_v1.py --check
python3 tests/linux_string_util_v1_source_eval.py --preflight --output build/string-util-source-preflight
python3 tests/linux_string_util_v1_source_eval.py --output build/string-util-source-eval
~~~

The evaluator blocks compiler, child-process, target-library and network calls.
Reports bind every Python dependency, HIA, ABI, lock, original and donor before
and after execution. Source and JSON integer text is retained without a
floating-point round trip.

## Next qualification boundary

The original-C regions, strim array-prefix domain and public harness are frozen.
Compile the correct and three wrong HIA variants with the established compilers;
verify four variants times four exports (sixteen static paths), then retain
actual native differential, alignment, reuse and protected-page observations. Independent saved replay and artifact readback
follow the actual campaign. Kernel consumers remain separate integration work.
