# Bounded command-line helpers: parse_option_str and next_arg

## Qualification status

This component supplies two bounded HIA implementations of the fixed Linux command-line helpers. Ordinary native qualification is PASS: 5,448 correct HIA calls and three deliberately incorrect witnesses were paired with the fixed original-C wrappers and immediate observation getters. Two separate public saved-record replays passed. The typed source campaign remains independently retained as a historical source-only result. Default-runtime adoption and full Linux acceptance remain pending; this userspace component does not change those kernel gates.

The implementation is src/linux_cmdline_helpers_v1.hepta. Its 19,338 bytes have SHA256 9ac0bcb2e484164bc3229511c7eaf9cf06e0a1d97ddd2546edb61c1dd2f8c328. The exact ABI is compatibility/native-linux-cmdline-helpers-v1-abi.json. The independently frozen source inventory binds the author, model, interpreter, literal vectors, complete original files, and framework donors.

## Resident-view ABI

| Export | Parameters | Metadata codes / words | Effects | Normal result |
|---|---|---|---|---|
| native_linux_parse_option_str_v1 | captured:readbuf, option:readbuf | [6,6] / 4 | read, trap (10) | 0 or 1 |
| native_linux_next_arg_v1 | arguments:mutbuf, result:mutbuf | [7,7] / 4 | read, write, trap (14) | Relative next cursor |

The profile is hepta.hia.program.disjoint.v1. Every complete declared view must be resident and each distinct root physically disjoint. Readonly input remains stable; mutable roots are exclusively owned for the call. View lengths are full u64 values and are never truncated to 32 bits.

Both parse inputs have length 1 through 4096 and must contain a first NUL within the declared view. The next_arg argument has the same bounds; its result view has length 16 through 4096. Sixteen bytes is the metadata access prefix, not the complete residency requirement. Shape checks precede all data access. Both required NUL checks precede parsing or any output write.

Invalid shape or a missing required NUL returns u64 18446744073709551360 (the bit pattern for -256). Complete caller roots remain unchanged. Shape refusals perform no loads; NUL refusals may read the admitted input prefix but perform no stores. Raw pointers, NULL roots, overlap, concurrency, page-fault recovery, physical addresses, and ownership transfer are outside this numeric resident-view contract.

## parse_option_str semantics

This is a case-sensitive comma-delimited search without whitespace trimming. An equals sign is not a boundary. The option itself may contain commas. Both views are admitted even when captured is empty; this explicit adapter rule is stricter than the original C function's empty-captured fast path.

A complete matching prefix is accepted only if its next byte is comma or NUL. If that boundary fails, comma scanning resumes after the whole candidate that just matched. Restarting at the old cursor changes behavior for comma-containing candidates.

| Captured before NUL | Option before NUL | Result |
|---|---|---:|
| empty | empty | 0 |
| , | empty | 1 |
| a, | empty | 0 |
| a,,b | empty | 1 |
| foobar | foo | 0 |
| foo=1 | foo | 0 |
| a,a,a, | a,a, | 0 |
| a,a, | a,a, | 1 |

No input byte is written. Suffixes after each original first NUL remain present in the observations and are not loaded. HIA computes bounded NUL positions and performs direct comparisons against stable bytes. This reproduces the result of the original repeated strlen/strncmp operations, without claiming identical C load counts.

## next_arg semantics and observable order

The function operates in place. Result bytes 0 through 7 hold the little-endian relative parameter offset. Bytes 8 through 15 hold the relative value offset, or UINT64_MAX when no value is present. A present empty value points to a valid NUL byte and is distinguishable from absence. The return is the relative next cursor, within zero through the original first-NUL offset. Every result byte after offset 15 and every untouched argument byte retains its caller value.

Only a quote at argument byte zero advances the parameter base. Every quote toggles quote state; a backslash does not escape it. Unmatched quotes are accepted. The equals-index sentinel is zero: an equals at relative index zero leaves that sentinel unset, so a later equals may become the delimiter. The implementation does not normalize hyphens and underscores; the original comment does not describe an executed transformation.

Whitespace uses the fixed Linux ctype table, including bytes 9, 10, 11, 12, 13, 32, and 160. Byte 133 is not whitespace. Leading whitespace is not skipped before the token scan. After the token terminator is replaced by NUL, the following whitespace is skipped.

Argument stores preserve the original execution order: the selected equals is zeroed; value-quote handling may zero a final quote; outer-quote handling observes that earlier write; and terminating whitespace, if present, is zeroed. At most three argument bytes are stored. The sixteen metadata bytes are then stored individually in ascending order. Metadata is never read by HIA. This ordering matters when the quote checks refer to the same final byte.

A bare initial quote has parameter offset one and next cursor one. The index-zero case is checked before looking one byte backward, so no underflow or out-of-view read occurs. For =x there is no value; for ==x the second equals is selected and the value offset is two.

## Fixed originals and source derivation

The complete unmodified originals are locked to gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d under tests/linux_reference/cmdline_helpers_v1_locked/. The source lock records byte length, SHA256, Git blob, upstream path, and exact inspected-region offset and length.

| Original | Complete bytes | Git blob |
|---|---:|---|
| lib/cmdline.c | 6720 | 40b98d943a9ae5e670fb2912174b65c2eb43ce0a |
| lib/ctype.c | 1426 | c819fe269eb2b6b60f9b70acf966307b50d45dc0 |
| include/linux/ctype.h | 1912 | bc95aef2219cf43437acca25f190bdf50ee54c4c |
| include/linux/string.h | 19201 | 5702daca4326b7ebbfcecf6a84f710fe75ef8542 |
| lib/tests/cmdline_kunit.c | 9362 | 12b85f255b651c2acfb54d8dfdf7991563a6fc8a |
| lib/string.c | 18566 | a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c |
| lib/string_helpers.c | 25180 | 98d6ed0eaab7e9f3d54e420c404629a28b925bf4 |

The inspected exact function regions are parse_option_str (cmdline.c offset 5438, 292 bytes), next_arg (5893, 802), generic strncmp (string.c 6275, 221), generic strlen (8748, 117), and skip_spaces (string_helpers.c 19743, 92). A later C reference must explicitly select the generic string definitions and distinguish exact compiled regions from retained whole source files. This source-only stage compiles none of them.

The frozen typed-author, source-interpreter, and HIA-helper donors are complete files from HeptaKernel commit 728a6c966a2c349ad90fccba72168985b71df5ca. The typed parser has two documented type-rule changes: mutbuf loads require read plus trap effects, and byte stores require write plus trap. The bounded first-NUL readonly helper and little-endian store helper are namespace-only derivations. The mutable first-NUL helper also changes readbuf parameters to mutbuf.

The author binds the complete correct template and three complete one-site variants, including every instruction, operand, definition, CFG edge, call, return, and parameter mapping. It is a verifier for these versioned templates, not a general HIA verifier. Actual author checks rejected 29 malformed sources; 20 also fail the typed structural parser independently.

## Explicit source budgets

The component has 9 functions, 63 blocks, 188 assignments, 4 static store instructions, and 63 terminators: 255 instructions in total. Calls are nonrecursive with maximum depth three.

Let V = 4096 and N = 4095. For parse_option_str, at most N candidates are reached. Candidate comparison indices strictly increase and examine at most N bytes. Every unsuccessful outer attempt advances beyond a comma or reaches NUL. The comma-search cursor is monotonic, including after a matching candidate with a failed boundary. Loads and stores remain within original NUL positions; intermediate cursor arithmetic is bounded by 8190.

The conservative complete parse instruction bound is 14*N*N + 40*N + 24*V + 512 = 235028966. It includes private helper statements, terminators, both first-NUL scans, and outer-loop work. The new component budget is 240000000 instructions. Its load bound is 2*N*N + 2*N + 2*V = 33554432, with zero stores.

For next_arg, bounded NUL discovery, quote scanning, whitespace skipping, helpers, and all sixteen metadata stores fit 80*V + 2048 = 329728 instructions. Its budget is 400000 instructions, 3*V + 16 = 12304 loads, and 19 stores.

These are new component limits. Earlier scalar and options interpreter limits, including the options two-million-instruction bound, remain unchanged. The native stack policy remains 65536 bytes; source interpretation does not establish its machine-code stack usage.

## Independent model and actual source campaign

The Python model uses bytes.startswith/find for comma searching, and quote-prefix parity with ordered byte postprocessing for next_arg. It does not reuse the HIA control-flow loops. All 256 ctype entries and all selected upstream KUnit literals are independently extracted from the locked original bytes.

The catalog has 5264 ordinary cases, including byte-domain positions, short comma/quote grammars, raw u64 shape metadata, enclosing-root offsets, missing NUL, long views, repeated-prefix quadratic examples, and fixed random inputs. Twenty-seven explicit literal examples provide independent anchors.

Three upstream KUnit groups contribute seven sequential next_arg calls on the same mutable Python allocations. Their absolute cursors are respectively 14/19, 8/9, and 5/9/18. Later calls use the previous actual cursor and mutated root; the model maintains separate state. Two additional sequences each perform success, missing-NUL refusal, and recovery on unchanged allocation identities. Their four caller updates are separately recorded and are not counted as calls.

| Actual interpreted calls | Count |
|---|---:|
| Ordinary correct cases | 5264 |
| Incorrect-template witnesses | 3 |
| Original sequential calls | 7 |
| Extra same-allocation reuse calls | 6 |
| Total attempted and completed calls | 5280 |
| Separate between-call update events | 4 |
| Attempt/return/update journal events | 10564 |

The actual maxima across this campaign were:

| Export | Instructions | Loads | Stores | Depth |
|---|---:|---:|---:|---:|
| parse_option_str | 44140557 | 6299647 | 0 | 2 |
| next_arg | 200920 | 8193 | 19 | 3 |

The report is source-eval-r1/report.json, 21630 bytes, SHA256 31aa4fe73826bd29823e9398ec20281c0a5e21fe5ea1417a57a90e00f1662485. Its status is PASS_SOURCE_ONLY. The unique durable process was 1a2c3519940-49c7-196ec, exit zero with complete 634-byte stdout and empty stderr. The process request/start/terminal/full-stream acquisition is terminal-provenance/source-eval-r1.json. After a controller-runtime reset, the original start response was recovered from its visible tool transcript and is explicitly labelled as recovered; terminal and stream observations were read from that same original process. No source campaign was rerun.

Every call retains full before/after enclosing roots, declared u64 lengths, view offsets, actual Python object identities, return value, and ordered stores. Python object identities describe interpreter allocations, not native addresses. Each load trace encodes root id, two-byte relative index, and loaded byte in four bytes. Store records include the number of earlier loads, enabling exact load/store interleaving reconstruction and full-root comparison. The 5135 unique gzip load traces total 9553926 compressed bytes and have both compressed-file and uncompressed-wire identities. All seventeen source inputs remained byte-identical throughout the run.

The call journal is source-calls.jsonl.gz (1996889 bytes, SHA256 476f273410c8806753f01b915f9896b22e26a1d607e9e185633e78811c7c7ddd). The event journal is source-events.jsonl.gz (2070484 bytes, SHA256 a8bc8c84d8504cf446097e031ee33db076de8fe34cb79f753a250cbe5411b532). The original source-only documentation and these exact source journals are retained with the native evidence. Their source-only process result is not relabelled as a native result.

## Incorrect-source controls

Each named variant changes one template site and retains the original ABI.

| Variant | Witness | Correct observation | Actual wrong observation |
|---|---|---|---|
| prefix-boundary-dropped | foobar / foo | return 0 | return 1 |
| nbsp-not-space | a, byte 0xa0, b | zero separator; next 2 | separator unchanged; next 3 |
| closing-quote-retained | quoted foo | closing quote zeroed | closing quote retained |

The whitespace mutation changes literal 160 to 161, so its semantic impact also includes misclassifying byte 161. The quote mutation changes comparison literal 34 to 35; it is not merely a deletion. Saved wrong-source observations bind the actual mutated source and the complete output roots.

## Reproduction and remaining qualification

Run the standalone source interpreter in an isolated Python process from a complete checkout, choosing a new output directory:

~~~
/usr/bin/python3.14 -I -S -B tests/linux_cmdline_helpers_v1_source_eval.py --output /absolute/new/source-eval-output
~~~

The evaluator performs its source preflight and emits the full journals and lossless load traces. Its preflight-only mode and exact arguments are documented by the script itself. Python integers preserve raw u64 lengths and sentinel values.

The source command above reproduces only the historical interpreter stage. The native and saved-output commands below reproduce the additional ordinary qualification. Runtime adoption and complete Linux replacement retain their separate acceptance gates.


## Actual ordinary native qualification

The main harness is tests/test_linux_cmdline_helpers_v1_native.py, with memory
support in tests/linux_cmdline_helpers_v1_memory.py and a saved-record replay
in tests/replay_linux_cmdline_helpers_v1.py. The correct build is explicitly
supplied to the campaign and reused. Three incorrect templates receive one
build and one actual distinguishing HIA call each; the correct-only ABI gate
is not applied to a declared wrong source.

| Actual stage | HIA calls | Original wrapper calls | Getter calls |
| --- | ---: | ---: | ---: |
| Ordinary catalog, original order and multiplicity | 5264 | 5264 | 5264 |
| Root geometry and ABI alignment | 128 | 128 | 128 |
| Same-allocation sequences | 13 | 13 | 13 |
| Isolated protected-memory cases | 43 | 43 | 43 |
| All correct cases | 5448 | 5448 | 5448 |
| Deliberately incorrect witnesses | 3 | 3 | 3 |
| Complete campaign | 5451 | 5451 | 5451 |

The combined actual entry count is 16,353. The flushed journal records 32,706
attempt/return events plus four separately identified caller updates.
The wrapper counters observe 5,312 admissions to the unchanged original
algorithms. Rejected shape/NUL cases still call the wrapper and getter, so
the original-entry count is deliberately smaller than the wrapper count.
The getter's upper word is fixed zero, with no WARN counter claimed.

There are 21,772 independently guarded live allocations in the complete
campaign. Each ordinary comparison owns distinct HIA/C pairs for both roots.
Actual root addresses, declared raw-u64 view lengths, separate view offsets,
alignment, complete prefixes/suffixes and guard bytes are retained. Final
native memory bytes are observations; the model's ordered stores are not
represented as a native per-store trace.

The original three KUnit groups contribute seven next_arg calls, with actual
cursor and literal checks at every transition. Two additional sequences
contribute six calls and four explicit first-root updates. All five groups
reuse their actual original HIA/C allocations. Later before-state equals
the previous actual after-state except for those recorded caller updates.
Result metadata and guards persist across each transition. The fixed
KUnit literals are data; the upstream KUnit runner was not executed.

The complete native report is 403,056 bytes, SHA256
09b0e36f5c779b61fc6448da84b79a004bdc95c79b137eb59d4aed7467958472.
Its 108 frozen source inputs and 609 artifact entries are retained without
rewriting raw u64 fields. Its status is PASS, with full-Linux acceptance
still HOLD and default_runtime_adopted false.

## Original-C compilation and stack measurements

The original-C wrapper receives real caller allocations. In particular,
next_arg mutates the actual caller argument root before pointer results
are converted to offsets and published into the first sixteen result
bytes. A missing value uses all-ones u64; a present empty value retains
its actual offset. Every result suffix byte remains intact.

The C compilation consumes exactly thirty actual dependency files,
verified from GCC's -MD output after canonicalization. They include three
complete original units (cmdline.c, kstrtox.c and ctype.c), seven exact
complete function regions, five complete original headers, fourteen
minimal host headers and the wrapper. The original vsprintf, string and
string_helpers translation units are retained as region parents, not
compiled in their entirety. The linked library has exactly the two
wrapper exports and the serial observation getter, with zero undefined
imports. Compile flags, unsigned plain char, LP64 assumptions, full original
parents and every included byte are bound by the fixed host-reference lock.

The correct HIA build records two subject compiler invocations and one
gate compiler invocation. Across the correct build and the three incorrect
builds, there are eight HIA subject invocations and four gate invocations.
The single C-reference compilation is recorded separately.

| Correct HIA entry | Body stack | Entry-inclusive peak | Required policy budget |
| --- | ---: | ---: | ---: |
| native_linux_parse_option_str_v1 | 3272 B | 3280 B | 13936 B |
| native_linux_next_arg_v1 | 5144 B | 5152 B | 19552 B |

The unchanged stack limit is 65,536 bytes. These are ordinary module-entry
measurements, separate from any full-kernel owner call chain. The correct
object is 18,808 bytes; its shared library is 30,304 bytes. The saved build
report is 8,131 bytes, SHA256
dc5a809b1d1274ca0cbbc5b573602cb734acf915a285fbd5fb81bd3f9a204f4e.

## Protected-memory observations

Forty-three isolated child processes each perform one HIA/wrapper/getter
triplet with inherited, previously verified target text. Their four
three-page mappings retain inaccessible surrounding pages.

| Case category | Calls |
| --- | ---: |
| Admitted resident parser; readonly roots | 8 |
| Admitted resident next_arg; writable roots | 8 |
| Invalid full-width shape; no data access permitted | 21 |
| Missing first NUL; second view inaccessible | 4 |
| Missing second NUL; resident roots | 2 |
| Total | 43 |

All 172 actual mappings, mmap/mprotect/munmap results, child identities,
normal exits and accessible-page before/after bytes are checked. Each side
of the observation contains 704,512 accessible-page bytes. Inaccessible
guard bytes are not described as observed. These raw-ABI access-order
probes supplement the resident-view contract; they do not supply kernel
fault recovery, physical-memory or ownership-transfer semantics.

## Two public saved-output replays

The producer and independent-root public replay each passed against the
same unchanged native report. Each read 747 exact inputs, recomputed four
builds and eight exported paths, rejected 380 malformed-record controls,
and executed four strictly bound static decoder commands with four paired
posix_spawn events. The decoder input text bytes, SHA256 and address are
bound to the saved ELF, and each allowed command includes its complete
argument vector.

Each replay also attempted and blocked four execution probes: target
library loading, target subprocess execution, direct target spawn and
altered decoder options. New HIA calls, C-wrapper calls, getter calls,
compiler invocations, target-library loads and target child processes are
all zero. The permitted decoder processes are explicitly counted.

The identical malformed-control files are 16,199,595 bytes, SHA256
06e7001b4f4cc02b769cbea336b48f8e9b0a7f6ee76ebba766b56b0c0f3cd1d6.
The producer replay report is 268,639 bytes, SHA256
18e29e4869523824456cfc4111ad8ec1ec20162088142341bdd28d8e1ee2092f.
The independent-root replay report is 268,635 bytes; its complete identity
is recorded in the retained publication manifest and original acquisition.

| Durable process | Operation | Actual result |
| --- | --- | --- |
| 1a2c39f4250-49c7-1a06d | Correct HIA build | exit 0; complete 677-byte stdout; empty stderr |
| 1a2c3adf79a-49c7-1a264 | Native differential campaign | exit 0; complete 1451-byte stdout; empty stderr |
| 1a2c3b00e2f-49c7-1a2ab | Producer public saved replay | exit 0; complete 1569-byte stdout; empty stderr |
| 1a2c3afe4e4-49c7-1a2a5 | Root public saved replay | exit 0; complete 1561-byte stdout; empty stderr |

Original request/start/status/full-stream records preserve the actual
process results. An earlier source-evaluation start recovered from the
visible transcript stays labelled recovered. The source-review evidence
writer's initial launch_unknown response is retained together with the
later authoritative exit-zero/full-stream observation and the
same-idempotency-key reconciliation. An unavailable original event, if any,
must stay unavailable; output-file existence is never used to invent an
unobserved exit or replace a failed observation.

## Reproduce the native and saved-output stages

Use a complete checkout and the already qualified core and disjoint
compiler paths, with fresh output directories:

~~~sh
make -f tools/linux_cmdline_helpers_v1.mk build-native-linux-cmdline-helpers-v1 \
  PYTHON=python3 \
  HIA_CORE_COMPILER=/absolute/qualified/core-compiler \
  HIA_DISJOINT_COMPILER_DIR=/absolute/qualified/disjoint \
  CMDLINE_HELPERS_BUILD_OUTPUT=/absolute/new/helpers-build

make -f tools/linux_cmdline_helpers_v1.mk native-linux-cmdline-helpers-v1 \
  PYTHON=python3 \
  HIA_CORE_COMPILER=/absolute/qualified/core-compiler \
  HIA_DISJOINT_COMPILER_DIR=/absolute/qualified/disjoint \
  CMDLINE_HELPERS_BUILD_REPORT=/absolute/new/helpers-build/report.json \
  CMDLINE_HELPERS_OUTPUT=/absolute/new/helpers-native

make -f tools/linux_cmdline_helpers_v1.mk verify-native-linux-cmdline-helpers-v1 \
  PYTHON=python3 \
  CMDLINE_HELPERS_SAVED_REPORT=/absolute/new/helpers-native/report.json \
  CMDLINE_HELPERS_REPLAY_OUTPUT=/absolute/new/helpers-saved-replay
~~~

The saved replay requires every recorded source/toolchain/artifact byte at
its retained path. Archive verification and later restoration must check
the exact complete payload identities and path containment before writing.
The publication manifest binds the final document, retainer, source
snapshot, original-C references, native records, both saved replays,
historical source records and independent reviews. The original source-only
documents remain preserved as historical inputs.

Kernel consumers, syscall integration, concurrent mutation, privileged
execution, complete owner stacks and default-runtime adoption remain
separate work. This component adds qualified ordinary HIA helpers; it does
not change the repository's global full-rewrite or full-Linux acceptance.
